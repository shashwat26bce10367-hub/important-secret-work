import React from 'react';
import {
  ArrowUpRight,
  Bot,
  Database,
  Lock,
  Pause,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  X,
  Zap,
} from 'lucide-react';
import type { RealtimeConnectionStatus } from '../../services/agentRealtimeClient';
import {
  AgentMemoryPersistenceDiagnosticsOut,
  AgentRealtimeEventOut,
  AgentRuntimeIdOut,
  AgentRuntimeStatusOut,
  AgentRuntimeTaskOut,
  AttackSimulationRunOut,
  AutonomousRuntimeStatusOut,
  BehavioralOverviewOut,
  CommandCenterTelemetrySnapshotOut,
  HealthResponse,
  IntelligenceOverviewOut,
  LiveDefenseProbeResultOut,
  LiveDefenseProbeTypeOut,
  LiveSecurityDefenseSnapshotOut,
  OracleStatisticsOut,
  PhantomNetHealthOut,
  ProofLoopStatisticsOut,
  RagStatusSnapshotOut,
  ResponseEngineHealthOut,
  ResponseEvaluatePayload,
  ResponseExecutionOut,
  ResponsePlanOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../../types/api';
import {
  AutonomousAgent,
  EnterpriseResource,
  EvidenceRecord,
  ModuleId,
  ThreatConstellationNode,
} from '../../types/nexus';
import {
  computeDataFreshness,
  type UniverseConnectionModel,
  type UniverseThreatBeaconModel,
} from '../../services/commandCenterData';
import { computeHonestPosture } from '../../utils/securityMetrics';

interface CommandCenterViewProps {
  agents: AutonomousAgent[];
  resources: EnterpriseResource[];
  threats: ThreatConstellationNode[];
  evidence: EvidenceRecord[];
  selectedAgentId: string | null;
  selectedResourceId: string | null;
  zenMode: boolean;
  backendStatus: 'connecting' | 'connected' | 'offline';
  backendHealth: HealthResponse | null;
  syncLoading: boolean;
  syncError: string | null;
  operatorEmail: string | null;
  operatorRole: 'admin' | 'user' | null;
  adminAuthenticated: boolean;
  firestoreConnected: boolean;
  dataEventCount: number;
  phantomIncidentCount: number;
  phantomHealth: PhantomNetHealthOut | null;
  proofLoopStats: ProofLoopStatisticsOut | null;
  oracleStats: OracleStatisticsOut | null;
  phaseCPosture?: {
    memoryDiag: AgentMemoryPersistenceDiagnosticsOut | null;
    ragStatus: RagStatusSnapshotOut | null;
    toolsTotal: number;
  } | null;
  latestSimulationRun?: AttackSimulationRunOut | null;
  simulationRunsCount?: number;
  behavioralOverview?: BehavioralOverviewOut | null;
  intelligenceOverview?: IntelligenceOverviewOut | null;
  unifiedEvents?: UnifiedSecurityEventOut[];
  phantomIncidents?: ThreatIncidentOut[];
  lastSyncedAt?: string | null;
  commandCenterTelemetry?: CommandCenterTelemetrySnapshotOut | null;
  wsStatus?: RealtimeConnectionStatus;
  realtimeEvents?: AgentRealtimeEventOut[];
  runtimeAgents?: AgentRuntimeStatusOut[];
  runtimeTasks?: AgentRuntimeTaskOut[];
  autonomousStatus?: AutonomousRuntimeStatusOut | null;
  autonomousBusy?: boolean;
  autonomousError?: string | null;
  canExecuteAgentRuntime?: boolean;
  onControlAutonomousRuntime?: (
    action: 'START' | 'PAUSE' | 'RUN_NOW',
    agentId?: AgentRuntimeIdOut
  ) => Promise<void> | void;
  liveDefenses?: LiveSecurityDefenseSnapshotOut | null;
  liveDefenseBusy?: LiveDefenseProbeTypeOut | null;
  liveDefenseError?: string | null;
  lastDefenseProbeResult?: LiveDefenseProbeResultOut | null;
  onRunLiveDefenseProbe?: (probeType: LiveDefenseProbeTypeOut) => Promise<void> | void;
  lastRuntimeUpdatedAt?: string | null;
  selectedConnection?: UniverseConnectionModel | null;
  selectedThreatBeacon?: UniverseThreatBeaconModel | null;
  responseHealth?: ResponseEngineHealthOut | null;
  responsePlans?: ResponsePlanOut[];
  responseHistory?: ResponseExecutionOut[];
  canEvaluateResponse?: boolean;
  canApproveOrExecuteResponse?: boolean;
  responseBusy?: boolean;
  onEvaluateResponse?: (payload: ResponseEvaluatePayload) => Promise<ResponsePlanOut | null>;
  onApproveResponsePlan?: (
    planId: string,
    reason: string,
    executeImmediately?: boolean
  ) => Promise<void>;
  onClearConnection?: () => void;
  onClearThreatBeacon?: () => void;
  onSelectIncidentId?: (incidentId: string) => void;
  onSync: () => void;
  onSignInOperator: () => void;
  onSignOutOperator: () => void;
  operatorEmailVerified?: boolean;
  verificationNotice?: string | null;
  verificationBusy?: boolean;
  onSendEmailVerification?: () => Promise<void>;
  onRefreshOperatorSession?: () => Promise<void>;
  onSelectAgent: (id: string | null) => void;
  onSelectResource: (id: string | null) => void;
  onNavigate: (mod: ModuleId) => void;
  onQuarantineAgent: (agentId: string) => void;
  onLaunchSignatureDemo?: (presentationMode?: boolean) => void;
  onLaunchHackathonDemo?: () => void;
}

export const CommandCenterView: React.FC<CommandCenterViewProps> = React.memo(({
  agents,
  resources,
  threats,
  evidence,
  selectedAgentId,
  selectedResourceId,
  zenMode,
  backendStatus,
  backendHealth,
  syncLoading,
  syncError,
  operatorEmail,
  operatorRole,
  adminAuthenticated,
  firestoreConnected,
  dataEventCount,
  phantomIncidentCount,
  phantomHealth,
  proofLoopStats,
  oracleStats,
  phaseCPosture = null,
  latestSimulationRun,
  simulationRunsCount = 0,
  behavioralOverview = null,
  intelligenceOverview = null,
  unifiedEvents = [],
  phantomIncidents = [],
  lastSyncedAt = null,
  commandCenterTelemetry = null,
  wsStatus = 'DISCONNECTED',
  realtimeEvents = [],
  runtimeAgents = [],
  runtimeTasks = [],
  autonomousStatus = null,
  autonomousBusy = false,
  autonomousError = null,
  canExecuteAgentRuntime = false,
  onControlAutonomousRuntime,
  liveDefenses = null,
  liveDefenseBusy = null,
  liveDefenseError = null,
  lastDefenseProbeResult = null,
  onRunLiveDefenseProbe,
  lastRuntimeUpdatedAt = null,
  selectedConnection = null,
  selectedThreatBeacon = null,
  responseHealth = null,
  responsePlans = [],
  responseHistory = [],
  canEvaluateResponse = false,
  canApproveOrExecuteResponse = false,
  responseBusy = false,
  onEvaluateResponse,
  onApproveResponsePlan,
  onClearConnection,
  onClearThreatBeacon,
  onSelectIncidentId,
  onSync,
  onSignInOperator,
  onSignOutOperator,
  operatorEmailVerified = true,
  verificationNotice = null,
  verificationBusy = false,
  onSendEmailVerification,
  onRefreshOperatorSession,
  onSelectAgent,
  onSelectResource,
  onNavigate,
  onQuarantineAgent,
  onLaunchSignatureDemo,
  onLaunchHackathonDemo,
}) => {
  if (zenMode) return null;

  const selectedAgent = agents.find((a) => a.id === selectedAgentId) ?? null;
  const selectedResource = resources.find((r) => r.id === selectedResourceId) ?? null;

  const activeAgents = agents.filter((a) => a.status !== 'quarantined').length;
  const isLive = backendStatus === 'connected';
  const freshness = computeDataFreshness(backendStatus, lastSyncedAt);
  const activeIncidentsCount = phantomIncidents.filter(
    (inc) => inc.status !== 'RESOLVED' && inc.status !== 'FALSE_POSITIVE'
  ).length;
  const resolvedIncidentsCount = phantomIncidents.filter(
    (inc) => inc.status === 'RESOLVED' || inc.status === 'FALSE_POSITIVE'
  ).length;
  const riskDistribution = {
    critical: behavioralOverview
      ? behavioralOverview.agent_assessments.filter((a) => a.risk.severity === 'CRITICAL').length
      : 0,
    high: behavioralOverview
      ? behavioralOverview.agent_assessments.filter((a) => a.risk.severity === 'HIGH').length
      : 0,
    medium: behavioralOverview
      ? behavioralOverview.agent_assessments.filter((a) => a.risk.severity === 'MEDIUM').length
      : 0,
    low: behavioralOverview
      ? behavioralOverview.agent_assessments.filter((a) => a.risk.severity === 'LOW').length
      : 0,
  };
  const authorizedCount = isLive
    ? evidence.filter((e) => e.verdict === 'authorized').length
    : 0;
  const blockedCount = isLive
    ? evidence.filter((e) => e.verdict !== 'authorized').length
    : 0;
  const suspiciousCount = Math.max(
    agents.filter((a) => a.status === 'suspicious' || a.status === 'quarantined').length,
    (liveDefenses?.suspiciousAgentDetection.suspiciousCount ?? 0) +
      (liveDefenses?.suspiciousAgentDetection.criticalCount ?? 0)
  );
  const sensitiveEvents = isLive
    ? evidence.filter((e) => e.severity === 'critical' || e.severity === 'warning').length
    : 0;
  const posture = computeHonestPosture({
    backendConnected: isLive,
    agents,
    incidents: phantomIncidents,
    behavioralOverview,
  });

  const ringCircumference = 2 * Math.PI * 26;
  const ringOffset =
    ringCircumference - ((posture.score ?? 0) / 100) * ringCircumference;

  const activeGeminiTask =
    runtimeTasks.find(
      (t) =>
        t.status === 'RUNNING' ||
        t.status === 'WAITING_FOR_TOOL' ||
        t.status === 'QUEUED' ||
        t.status === 'PENDING'
    ) ??
    runtimeTasks[0] ??
    null;

  return (
    <div className="pointer-events-none fixed inset-0 z-20 p-5 pt-20 pb-20 flex justify-between items-start">
      {/* LEFT CORNER: Monumental Posture Ring + Unified Telemetry Readout */}
      <div className="flex flex-col gap-3 max-w-[300px] max-h-full overflow-y-auto pr-0.5">
        <div className="pointer-events-auto obsidian-glass rounded-2xl p-4">
          <div className="flex items-center gap-4">
            <div className="relative w-16 h-16 shrink-0 flex items-center justify-center">
              <svg className="w-16 h-16 -rotate-90" viewBox="0 0 64 64">
                <circle
                  cx="32"
                  cy="32"
                  r="26"
                  fill="none"
                  stroke="rgba(148, 163, 184, 0.14)"
                  strokeWidth="4"
                />
                <circle
                  cx="32"
                  cy="32"
                  r="26"
                  fill="none"
                  stroke={posture.available ? '#22d3ee' : '#64748b'}
                  strokeWidth="4"
                  strokeLinecap="round"
                  strokeDasharray={ringCircumference}
                  strokeDashoffset={ringOffset}
                />
              </svg>
              <span className="absolute font-mono-tech text-sm font-semibold text-slate-100 tabular-nums">
                {posture.displayValue}
              </span>
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[11px] font-medium text-cyan-400 tracking-wide uppercase">
                  Global Posture · {posture.statusLabel}
                </p>
                <button
                  type="button"
                  onClick={onSync}
                  disabled={syncLoading}
                  title="Sync from Security Gateway"
                  className="text-slate-400 hover:text-cyan-300 disabled:opacity-40 transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncLoading ? 'animate-spin' : ''}`} />
                </button>
              </div>
              <h1 className="font-display text-base font-semibold text-slate-100 leading-tight mt-0.5">
                TrustFabric Nexus
              </h1>
              <p className="text-xs text-slate-400 mt-0.5 truncate">
                {activeAgents} active entities · {resources.length} systems
              </p>
              <p className="text-[10px] font-mono-tech text-slate-500 mt-0.5 truncate">
                {posture.factors.map((f) => `${f.label} ${f.impact}`).join(' · ')}
              </p>
            </div>
          </div>

          <div className="mt-2.5 flex items-center justify-between text-[10px] font-mono-tech px-2.5 py-1.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
            <span className="text-slate-400">Gateway</span>
            <span
              className={
                freshness.state === 'FRESH'
                  ? 'text-emerald-400'
                  : freshness.state === 'STALE'
                  ? 'text-amber-300'
                  : backendStatus === 'connecting'
                  ? 'text-cyan-300'
                  : 'text-rose-400'
              }
            >
              {backendStatus === 'connected'
                ? freshness.state === 'STALE'
                  ? `STALE · ${freshness.ageSeconds ?? '?'}s ago`
                  : `LIVE · ${backendHealth?.database_status ?? 'OK'}`
                : backendStatus === 'connecting'
                ? 'CONNECTING...'
                : 'OFFLINE · GATEWAY DISCONNECTED'}
            </span>
          </div>

          <div className="mt-1.5 flex items-center justify-between gap-2 text-[10px] font-mono-tech px-2.5 py-1.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
            <span className="text-slate-400 truncate">
              {operatorEmail
                ? `${operatorEmail} (${(operatorRole ?? 'user').toUpperCase()})`
                : firestoreConnected
                ? 'Firestore Ready · Operator Unauthenticated'
                : 'Operator Unauthenticated'}
            </span>
            {operatorEmail ? (
              <button
                type="button"
                onClick={onSignOutOperator}
                className="text-amber-300 hover:text-amber-200 shrink-0"
              >
                Sign out
              </button>
            ) : (
              <button
                type="button"
                onClick={onSignInOperator}
                className="text-cyan-300 hover:text-cyan-200 shrink-0"
              >
                Sign In
              </button>
            )}
          </div>

          {operatorEmail && !operatorEmailVerified && (
            <div className="mt-1.5 px-2.5 py-1.5 rounded-lg bg-amber-950/40 border border-amber-500/35 text-[10px] space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-amber-200 font-mono-tech">
                  Email unverified · Verify to unlock operator role
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  {onSendEmailVerification && (
                    <button
                      type="button"
                      disabled={verificationBusy}
                      onClick={() => void onSendEmailVerification()}
                      className="text-amber-300 hover:text-amber-100 underline disabled:opacity-50"
                    >
                      Send Link
                    </button>
                  )}
                  {onRefreshOperatorSession && (
                    <button
                      type="button"
                      disabled={verificationBusy}
                      onClick={() => void onRefreshOperatorSession()}
                      className="text-cyan-300 hover:text-cyan-100 underline disabled:opacity-50"
                    >
                      Refresh
                    </button>
                  )}
                </div>
              </div>
              {verificationNotice && (
                <p className="text-emerald-300">{verificationNotice}</p>
              )}
            </div>
          )}

          {freshness.state === 'STALE' && (
            <p className="mt-2 text-[11px] text-amber-200 bg-amber-950/35 border border-amber-500/35 rounded-lg px-2.5 py-1.5">
              Telemetry last synced {freshness.ageSeconds}s ago. Click refresh to poll latest state.
            </p>
          )}

          {syncError && (
            <p className="mt-2 text-[11px] text-rose-300 bg-rose-950/40 border border-rose-500/30 rounded-lg px-2.5 py-1.5">
              {syncError}
            </p>
          )}

          <div className="mt-3.5 pt-3.5 border-t border-slate-800/80 grid grid-cols-2 gap-x-4 gap-y-2.5">
            <div>
              <p className="text-[11px] text-slate-400">Authorized Actions</p>
              <p className="font-mono-tech text-sm font-semibold text-emerald-400 tabular-nums mt-0.5">
                {authorizedCount.toLocaleString()}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Blocked Actions</p>
              <p className="font-mono-tech text-sm font-semibold text-rose-400 tabular-nums mt-0.5">
                {blockedCount}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Suspicious Agents</p>
              <p className="font-mono-tech text-sm font-semibold text-amber-300 tabular-nums mt-0.5">
                {suspiciousCount}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Security Events</p>
              <p className="font-mono-tech text-sm font-semibold text-violet-300 tabular-nums mt-0.5">
                {sensitiveEvents}
              </p>
            </div>
          </div>

          {/* Consolidated Phase 8 & Phase D Command Center Telemetry (Truthful: Live vs Unavailable) */}
          <div className="mt-3 pt-3 border-t border-slate-800/80 space-y-1.5 text-[10px]">
            <div className="flex items-center justify-between">
              <span className="uppercase tracking-wider text-slate-400 font-medium">
                Live Security Command Center
              </span>
              <span
                className={`font-mono-tech ${
                  !isLive || !adminAuthenticated
                    ? 'text-amber-300'
                    : wsStatus === 'CONNECTED'
                    ? 'text-emerald-300'
                    : 'text-cyan-300'
                }`}
              >
                {!isLive
                  ? 'OFFLINE'
                  : !adminAuthenticated
                  ? 'AUTH LOCKED'
                  : wsStatus === 'CONNECTED'
                  ? 'WS LIVE'
                  : 'POLLING FALLBACK'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Agents (On/Busy/Off/Susp)</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.agents.online}/${commandCenterTelemetry.agents.busy}/${commandCenterTelemetry.agents.offline}/${commandCenterTelemetry.agents.suspendedOrRevoked} (${commandCenterTelemetry.agents.totalRegistered})`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Tasks (Act/Q/Done/Fail)</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.tasks.active}/${commandCenterTelemetry.tasks.queued}/${commandCenterTelemetry.tasks.completed}/${commandCenterTelemetry.tasks.failedOrCancelled}`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">A2A Comms (Routed/Rej)</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.a2aCommunications.totalRouted} rt · ${commandCenterTelemetry.a2aCommunications.rejected} rej`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Tools (Allw/Deny/Pend)</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.tools.allowed}/${commandCenterTelemetry.tools.denied}/${commandCenterTelemetry.tools.pendingApprovals}`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">DLP &amp; Enforcement</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.dataAndDlp.dlpBlocked} dlp · ${commandCenterTelemetry.policiesAndEnforcement.enforcementVerified} ver`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Incidents (Act / Res)</span>
              <span className="font-mono-tech tabular-nums">
                {isLive && adminAuthenticated
                  ? `${activeIncidentsCount} act · ${resolvedIncidentsCount} res (${phantomIncidentCount})`
                  : isLive && phantomHealth
                  ? `Auth req. · ${phantomHealth.active_decoys_count} decoys`
                  : 'Unavailable'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Unified Intel &amp; Threat</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive
                  ? 'Unavailable'
                  : !adminAuthenticated
                  ? 'Admin Auth Req.'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.securityPosture.currentThreatLevel} · ${commandCenterTelemetry.securityPosture.threatsContained}/${commandCenterTelemetry.securityPosture.threatsDetected} cont`
                  : intelligenceOverview
                  ? `${intelligenceOverview.platform_risk.level} · ${intelligenceOverview.platform_risk.score}/100 (${unifiedEvents.length} evt)`
                  : `${dataEventCount} data evt`}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">PROOFLOOP Engine</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive
                  ? 'Unavailable'
                  : !adminAuthenticated
                  ? 'Admin Auth Req.'
                  : proofLoopStats
                  ? `${proofLoopStats.verified_count}/${proofLoopStats.total_verifications} VERIFIED${
                      proofLoopStats.demo_records_count > 0
                        ? ` (${proofLoopStats.demo_records_count} synth)`
                        : ''
                    }`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">ORACLE ZERO Ledger</span>
              <span
                className={`font-mono-tech tabular-nums ${
                  oracleStats?.ledger_status === 'INTACT'
                    ? 'text-emerald-300'
                    : oracleStats &&
                      oracleStats.ledger_status !== 'NOT_VERIFIED'
                    ? 'text-rose-300'
                    : 'text-slate-300'
                }`}
              >
                {!isLive
                  ? 'Unavailable'
                  : !adminAuthenticated
                  ? 'Admin Auth Req.'
                  : oracleStats
                  ? `${oracleStats.ledger_status} · ${oracleStats.total_indexed_evidence} ev${
                      oracleStats.synthetic_demo_count > 0
                        ? ` (${oracleStats.synthetic_demo_count} synth)`
                        : ''
                    }`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Agent Memory &amp; RAG</span>
              <span className="font-mono-tech tabular-nums text-cyan-300">
                {!isLive
                  ? 'Unavailable'
                  : !adminAuthenticated
                  ? 'Admin Auth Req.'
                  : commandCenterTelemetry
                  ? `${commandCenterTelemetry.memoryAndRag.activeMemories} mem · ${commandCenterTelemetry.memoryAndRag.activeRagDocs} rag (${commandCenterTelemetry.memoryAndRag.ragBlocksCount} blk)`
                  : phaseCPosture?.memoryDiag || phaseCPosture?.ragStatus
                  ? `${phaseCPosture.memoryDiag?.activeMemories ?? 0} mem · ${
                      phaseCPosture.ragStatus?.activeDocuments ?? 0
                    } rag · ${phaseCPosture.toolsTotal} tools`
                  : 'Syncing...'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="text-slate-400">Persistence Scope</span>
              <span className="font-mono-tech text-amber-300">
                {!isLive
                  ? 'Local Demo Only'
                  : commandCenterTelemetry
                  ? commandCenterTelemetry.persistence.scope
                  : backendHealth?.firestore_connection_status ===
                    'OPERATOR_TOKEN_VERIFIED'
                  ? 'Operator Firestore'
                  : 'RAM (Non-Autonomous)'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-400">
              <span>Updated</span>
              <span className="font-mono-tech tabular-nums">
                {!isLive || !adminAuthenticated
                  ? 'Unavailable'
                  : (lastRuntimeUpdatedAt ?? commandCenterTelemetry?.lastUpdatedAt ?? lastSyncedAt)
                  ? new Date(
                      lastRuntimeUpdatedAt ??
                        commandCenterTelemetry?.lastUpdatedAt ??
                        lastSyncedAt!
                    ).toLocaleTimeString()
                  : 'Unavailable'}
              </span>
            </div>
          </div>

          <div className="mt-3.5 pt-3 border-t border-slate-800/80 grid grid-cols-2 gap-1.5">
            <button
              type="button"
              onClick={() => onNavigate('simulation')}
              className="py-1.5 px-2.5 rounded-lg bg-cyan-500/15 border border-cyan-400/35 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
            >
              <Zap className="w-3 h-3" />
              <span>Attack Replay</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('phantomnet')}
              className="py-1.5 px-2.5 rounded-lg bg-slate-800/70 border border-slate-700/60 text-[11px] font-medium text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap"
            >
              Observatory
            </button>
            <button
              type="button"
              onClick={() => onNavigate('analytics')}
              className="py-1.5 px-2.5 rounded-lg bg-slate-800/70 border border-slate-700/60 text-[11px] font-medium text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap"
            >
              Risk Heatmap
            </button>
            <button
              type="button"
              onClick={() => onNavigate('evidence')}
              className="py-1.5 px-2.5 rounded-lg bg-slate-800/70 border border-slate-700/60 text-[11px] font-medium text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap"
            >
              Evidence Graph
            </button>
          </div>
        </div>

        {/* Compact Live Security Feed */}
        <div className="hidden md:block pointer-events-auto obsidian-panel rounded-2xl p-3.5">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-medium text-slate-400 uppercase tracking-wider">
              Live Verification Feed
            </span>
            <button
              type="button"
              onClick={() => onNavigate('evidence')}
              className="text-[11px] text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5"
            >
              <span>Vault</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2">
            {evidence.length === 0 ? (
              <p className="text-xs text-slate-500 py-2">No audit records recorded yet.</p>
            ) : (
              evidence.slice(0, 3).map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => onNavigate('evidence')}
                  className="w-full text-left p-2 rounded-lg bg-slate-900/60 hover:bg-slate-800/70 border border-slate-800/80 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-200 truncate">
                      {ev.agentName}
                    </span>
                    <span
                      className={`text-[10px] font-mono-tech uppercase ${
                        ev.verdict === 'authorized'
                          ? 'text-emerald-400'
                          : ev.verdict === 'contained'
                          ? 'text-rose-400'
                          : 'text-amber-300'
                      }`}
                    >
                      {ev.verdict}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 truncate mt-0.5">{ev.eventType}</p>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* RIGHT CORNER: Contextual Selected Entity Inspector OR Live Threat Intelligence */}
      <div className="w-[340px] max-w-[90vw] max-h-full overflow-y-auto pr-0.5 space-y-3">
        {selectedAgent ? (
          <div className="pointer-events-auto obsidian-glass rounded-2xl p-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  Autonomous Entity
                </p>
                <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                  {selectedAgent.name}
                </h2>
                <p className="text-xs text-slate-400">{selectedAgent.role}</p>
              </div>
              <button
                type="button"
                onClick={() => onSelectAgent(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
                aria-label="Close entity inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="mt-3.5 pt-3 border-t border-slate-800/80 grid grid-cols-3 gap-2 text-center">
              <div className="p-2 rounded-lg bg-slate-900/70">
                <p className="text-[10px] text-slate-400">Trust</p>
                <p className="font-mono-tech text-sm font-semibold text-cyan-300 tabular-nums">
                  {selectedAgent.trustScore}%
                </p>
              </div>
              <div className="p-2 rounded-lg bg-slate-900/70">
                <p className="text-[10px] text-slate-400">Drift</p>
                <p className="font-mono-tech text-sm font-semibold text-slate-100 tabular-nums">
                  {selectedAgent.anomalyDrift.toFixed(2)}
                </p>
              </div>
              <div className="p-2 rounded-lg bg-slate-900/70">
                <p className="text-[10px] text-slate-400">Depth</p>
                <p className="font-mono-tech text-sm font-semibold text-slate-100 tabular-nums">
                  L{selectedAgent.delegationDepth}
                </p>
              </div>
            </div>

            <div className="mt-3.5">
              <p className="text-[11px] font-medium text-slate-400 mb-1.5">
                Delegated Identity
              </p>
              <p className="font-mono-tech text-[11px] text-slate-300 bg-slate-950/80 px-2.5 py-1.5 rounded-md border border-slate-800 truncate">
                {selectedAgent.did}
              </p>
            </div>

            <div className="mt-3.5">
              <p className="text-[11px] font-medium text-slate-400 mb-1.5">
                Active Capabilities
              </p>
              <div className="space-y-1">
                {selectedAgent.permissions.slice(0, 3).map((perm) => (
                  <div
                    key={perm}
                    className="font-mono-tech text-[11px] text-slate-300 flex items-center gap-1.5"
                  >
                    <Lock className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span className="truncate">{perm}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('agents')}
                className="flex-1 py-2 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100 transition-colors whitespace-nowrap"
              >
                Full Universe Dossier
              </button>
              {selectedAgent.status !== 'quarantined' && (
                <button
                  type="button"
                  onClick={() => onQuarantineAgent(selectedAgent.id)}
                  className="py-2 px-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs font-medium text-rose-300 hover:bg-rose-500/25 transition-colors whitespace-nowrap"
                >
                  Suspend
                </button>
              )}
            </div>
          </div>
        ) : selectedResource ? (
          <div className="pointer-events-auto obsidian-glass rounded-2xl p-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-[11px] font-mono-tech text-violet-400 uppercase">
                  {selectedResource.isDecoy ? 'PhantomNet Decoy' : 'Enterprise Resource'}
                </p>
                <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                  {selectedResource.name}
                </h2>
                <p className="text-xs text-slate-400">
                  {selectedResource.ownerTeam} · {selectedResource.recordsCount}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onSelectResource(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
                aria-label="Close resource inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="mt-3.5 pt-3 border-t border-slate-800/80 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Classification</span>
                <span className="font-mono-tech uppercase text-violet-300">
                  {selectedResource.classification}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Encryption</span>
                <span className="text-slate-200">{selectedResource.encryption}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Resource Code</span>
                <span className="font-mono-tech text-cyan-300">{selectedResource.id}</span>
              </div>
            </div>

            <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('datashadow')}
                className="flex-1 py-2 px-3 rounded-lg bg-violet-500/15 border border-violet-400/40 text-xs font-medium text-violet-200 hover:bg-violet-500/25 transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <Database className="w-3.5 h-3.5" />
                <span>Inspect DataShadow</span>
              </button>
            </div>
          </div>
        ) : selectedThreatBeacon ? (
          <div className="pointer-events-auto obsidian-glass rounded-2xl p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-[11px] font-mono-tech text-rose-400 uppercase">
                  3D Threat Indicator · {selectedThreatBeacon.severity}
                </p>
                <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                  {selectedThreatBeacon.title}
                </h2>
                <p className="text-xs font-mono-tech text-slate-400">
                  {selectedThreatBeacon.incidentId} · {selectedThreatBeacon.provenance}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onClearThreatBeacon?.()}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
                aria-label="Close threat indicator inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="pt-2.5 border-t border-slate-800/80 space-y-1.5 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-400">Agent</span>
                <span className="font-mono-tech text-cyan-300">
                  {selectedThreatBeacon.agentName} ({selectedThreatBeacon.agentId})
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Incident Status</span>
                <span className="font-mono-tech text-amber-300">{selectedThreatBeacon.status}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Backend Risk Score</span>
                <span className="font-mono-tech text-rose-300 tabular-nums">
                  {selectedThreatBeacon.riskScore}/100
                </span>
              </div>
            </div>
            <div className="pt-2 border-t border-slate-800/80 flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  onSelectIncidentId?.(selectedThreatBeacon.incidentId);
                  onNavigate('phantomnet');
                }}
                className="flex-1 py-2 px-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs font-medium text-rose-200 hover:bg-rose-500/25 transition-colors whitespace-nowrap"
              >
                Investigate in PhantomNet
              </button>
              <button
                type="button"
                onClick={() => onSelectAgent(selectedThreatBeacon.agentId)}
                className="py-2 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100 transition-colors whitespace-nowrap"
              >
                Focus Agent
              </button>
            </div>
          </div>
        ) : selectedConnection ? (
          <div className="pointer-events-auto obsidian-glass rounded-2xl p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  {selectedConnection.kind.replace(/_/g, ' ')} · {selectedConnection.severity}
                </p>
                <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                  {selectedConnection.label}
                </h2>
                <p className="text-xs font-mono-tech text-slate-400">
                  {selectedConnection.sourceLabel} → {selectedConnection.targetLabel}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onClearConnection?.()}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
                aria-label="Close connection inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/75 p-2.5 rounded-lg border border-slate-800">
              {selectedConnection.detail}
            </p>
            <div className="space-y-1 text-[11px] font-mono-tech">
              <div className="flex justify-between">
                <span className="text-slate-400">Provenance</span>
                <span className={selectedConnection.isSyntheticDemo ? 'text-violet-300' : 'text-emerald-300'}>
                  {selectedConnection.provenance}
                </span>
              </div>
              {selectedConnection.recordIds.length > 0 && (
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Record Refs</span>
                  <span className="text-cyan-300 truncate">
                    {selectedConnection.recordIds.slice(0, 2).join(', ')}
                  </span>
                </div>
              )}
            </div>
            <div className="pt-2 border-t border-slate-800/80 flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('evidence')}
                className="flex-1 py-2 px-3 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition-colors whitespace-nowrap"
              >
                Inspect Evidence Graph
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* Live Gemini AI Agents Activity Card */}
            <div className="hidden md:block pointer-events-auto obsidian-glass rounded-2xl p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Bot className="w-4 h-4 text-cyan-400 shrink-0" />
                  <h2 className="font-display text-sm font-semibold text-slate-100 truncate">
                    Live Gemini AI Agents
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('agents')}
                  className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5 shrink-0"
                >
                  <span>Open Runtime</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>

              {!isLive ? (
                <p className="text-xs text-slate-400">
                  Connect to the backend server to monitor real Gemini agents.
                </p>
              ) : !adminAuthenticated ? (
                <div className="space-y-2">
                  <p className="text-xs text-slate-400">
                    Sign in with your operator account to inspect live Gemini agent tasks and outputs.
                  </p>
                  <button
                    type="button"
                    onClick={onSignInOperator}
                    className="w-full py-1.5 px-2.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-100 hover:bg-cyan-500/30 flex items-center justify-center gap-1.5"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>Sign In to View Live Tasks</span>
                  </button>
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech">
                    <span
                      className={
                        autonomousStatus?.providerExecutionMode === 'UNAVAILABLE'
                          ? 'text-rose-300'
                          : autonomousStatus?.enabled
                          ? 'text-emerald-300'
                          : 'text-amber-300'
                      }
                    >
                      {autonomousStatus?.providerExecutionMode === 'UNAVAILABLE'
                        ? 'GEMINI KEY MISSING'
                        : autonomousStatus?.enabled
                        ? `AUTO-WORK ON · ${Math.round((autonomousStatus.intervalMs || 45000) / 1000)}s`
                        : 'AUTO-WORK PAUSED'}
                    </span>
                    <span className="text-slate-400 tabular-nums">
                      {autonomousStatus
                        ? `${autonomousStatus.totalCompleted} done · ${autonomousStatus.totalFailed} fail`
                        : `${runtimeTasks.length} tasks`}
                    </span>
                  </div>

                  {runtimeAgents.length > 0 && (
                    <div className="grid grid-cols-5 gap-1">
                      {runtimeAgents.map((ag) => (
                        <button
                          key={ag.agentId}
                          type="button"
                          onClick={() => {
                            onSelectAgent(ag.agentId);
                            onNavigate('agents');
                          }}
                          title={`${ag.name}: ${ag.currentActivitySummary ?? ag.presenceStatus ?? 'ONLINE'}`}
                          className={`p-1 rounded-lg border text-center transition-colors ${
                            ag.presenceStatus === 'BUSY'
                              ? 'bg-cyan-500/15 border-cyan-400/60'
                              : ag.presenceStatus === 'ONLINE'
                              ? 'bg-slate-900/80 border-slate-800 hover:border-cyan-400/40'
                              : 'bg-slate-950/80 border-rose-500/40'
                          }`}
                        >
                          <div className="font-mono-tech text-[9px] text-slate-200 truncate">
                            {ag.agentId.replace('AGT-', '').replace('-001', '')}
                          </div>
                          <div
                            className={`font-mono-tech text-[8px] uppercase ${
                              ag.presenceStatus === 'BUSY'
                                ? 'text-cyan-300'
                                : ag.presenceStatus === 'ONLINE'
                                ? 'text-emerald-400'
                                : 'text-amber-300'
                            }`}
                          >
                            {ag.presenceStatus ?? 'ONLINE'}
                          </div>
                        </button>
                      ))}
                    </div>
                  )}

                  {activeGeminiTask ? (
                    <button
                      type="button"
                      onClick={() => onNavigate('agents')}
                      className="w-full text-left p-2.5 rounded-xl bg-slate-950/80 hover:bg-slate-900/90 border border-slate-800 space-y-1 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech">
                        <span className="text-cyan-300 truncate">
                          {activeGeminiTask.agentName} ({activeGeminiTask.agentId})
                        </span>
                        <span
                          className={`shrink-0 ${
                            activeGeminiTask.status === 'COMPLETED'
                              ? 'text-emerald-400'
                              : activeGeminiTask.status === 'FAILED' ||
                                activeGeminiTask.status === 'TIMED_OUT'
                              ? 'text-rose-400'
                              : 'text-cyan-300'
                          }`}
                        >
                          {activeGeminiTask.status}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-300 line-clamp-2">
                        {activeGeminiTask.objective}
                      </p>
                      {activeGeminiTask.result?.summary ? (
                        <p className="text-[11px] text-emerald-200/90 line-clamp-2 pt-1 border-t border-slate-800/80">
                          {activeGeminiTask.result.summary}
                        </p>
                      ) : activeGeminiTask.errorMessage ? (
                        <p className="text-[11px] text-rose-300 line-clamp-2 pt-1 border-t border-slate-800/80">
                          {activeGeminiTask.errorMessage}
                        </p>
                      ) : activeGeminiTask.steps.length > 0 ? (
                        <p className="text-[10px] font-mono-tech text-cyan-300/90 truncate pt-1 border-t border-slate-800/80">
                          Step {activeGeminiTask.steps[activeGeminiTask.steps.length - 1].stepNumber}:{' '}
                          {activeGeminiTask.steps[activeGeminiTask.steps.length - 1].summary}
                        </p>
                      ) : null}
                      <div className="flex items-center justify-between text-[10px] font-mono-tech text-slate-500 pt-0.5">
                        <span>{activeGeminiTask.executionMode}</span>
                        <span>
                          {activeGeminiTask.stepsExecuted} steps · {activeGeminiTask.toolCallsExecuted} tools
                        </span>
                      </div>
                    </button>
                  ) : (
                    <p className="text-xs text-slate-400 py-1">
                      Starting first live Gemini agent task shortly — or trigger one now.
                    </p>
                  )}

                  {autonomousError && (
                    <p className="text-[11px] text-rose-300 line-clamp-2">{autonomousError}</p>
                  )}

                  {canExecuteAgentRuntime && onControlAutonomousRuntime && (
                    <div className="grid grid-cols-2 gap-1.5 pt-0.5">
                      <button
                        type="button"
                        disabled={autonomousBusy}
                        onClick={() =>
                          void onControlAutonomousRuntime(
                            autonomousStatus?.enabled ? 'PAUSE' : 'START'
                          )
                        }
                        className="py-1.5 px-2 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-400/50 text-[11px] font-medium text-slate-200 disabled:opacity-45 flex items-center justify-center gap-1 whitespace-nowrap"
                      >
                        {autonomousStatus?.enabled ? (
                          <>
                            <Pause className="w-3 h-3 text-amber-300" />
                            <span>Pause Auto</span>
                          </>
                        ) : (
                          <>
                            <Play className="w-3 h-3 text-emerald-300" />
                            <span>Resume Auto</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        disabled={autonomousBusy}
                        onClick={() => void onControlAutonomousRuntime('RUN_NOW')}
                        className="py-1.5 px-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-[11px] font-semibold text-cyan-100 disabled:opacity-45 flex items-center justify-center gap-1 whitespace-nowrap"
                      >
                        <Play className="w-3 h-3" />
                        <span>{autonomousBusy ? 'Running...' : 'Run Task Now'}</span>
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Live Security Defenses: Replay Prevention, Unauthorized Tool Blocking & Suspicious-Agent Detection */}
            {isLive && adminAuthenticated && (
              <div className="pointer-events-auto obsidian-glass rounded-2xl p-3.5 border border-emerald-500/30 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Lock className="w-4 h-4 text-emerald-400 shrink-0" />
                    <h2 className="font-display text-sm font-semibold text-slate-100 truncate">
                      Live Security Defenses
                    </h2>
                  </div>
                  <span className="text-[10px] font-mono-tech uppercase text-emerald-300 shrink-0">
                    {wsStatus === 'CONNECTED' ? 'LIVE GUARD' : 'ACTIVE'}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-1.5 text-center">
                  <div className="p-2 rounded-xl bg-slate-900/80 border border-slate-800">
                    <div className="text-[10px] text-slate-400 truncate">Replay Blocked</div>
                    <div className="font-mono-tech text-sm font-semibold text-cyan-300 tabular-nums mt-0.5">
                      {liveDefenses?.replayPrevention.totalBlocked ?? 0}
                    </div>
                    <div className="text-[9px] font-mono-tech text-slate-500 truncate">
                      {liveDefenses?.replayPrevention.trackedNonces ?? 0} nonces
                    </div>
                  </div>
                  <div className="p-2 rounded-xl bg-slate-900/80 border border-slate-800">
                    <div className="text-[10px] text-slate-400 truncate">Tool Blocked</div>
                    <div className="font-mono-tech text-sm font-semibold text-amber-300 tabular-nums mt-0.5">
                      {liveDefenses?.toolAccessBlocking.totalBlocked ?? 0}
                    </div>
                    <div className="text-[9px] font-mono-tech text-slate-500 truncate">
                      {liveDefenses?.toolAccessBlocking.totalAllowed ?? 0} allowed
                    </div>
                  </div>
                  <div className="p-2 rounded-xl bg-slate-900/80 border border-slate-800">
                    <div className="text-[10px] text-slate-400 truncate">Suspicious</div>
                    <div
                      className={`font-mono-tech text-sm font-semibold tabular-nums mt-0.5 ${
                        ((liveDefenses?.suspiciousAgentDetection.criticalCount ?? 0) +
                          (liveDefenses?.suspiciousAgentDetection.suspiciousCount ?? 0)) >
                        0
                          ? 'text-rose-400'
                          : 'text-emerald-300'
                      }`}
                    >
                      {(liveDefenses?.suspiciousAgentDetection.criticalCount ?? 0) +
                        (liveDefenses?.suspiciousAgentDetection.suspiciousCount ?? 0)}
                    </div>
                    <div className="text-[9px] font-mono-tech text-slate-500 truncate">
                      {liveDefenses?.suspiciousAgentDetection.watchCount ?? 0} watch
                    </div>
                  </div>
                </div>

                {liveDefenses && liveDefenses.suspiciousAgentDetection.flaggedAgents.length > 0 && (
                  <div className="p-2 rounded-xl bg-rose-950/35 border border-rose-500/35 space-y-1">
                    <div className="flex items-center justify-between text-[10px] font-mono-tech">
                      <span className="text-rose-300 uppercase">Flagged Agent</span>
                      <span className="text-rose-200 tabular-nums">
                        {liveDefenses.suspiciousAgentDetection.flaggedAgents[0].detectionState} ·{' '}
                        {liveDefenses.suspiciousAgentDetection.flaggedAgents[0].riskScore}/100
                      </span>
                    </div>
                    <div className="text-[11px] font-medium text-slate-100 truncate">
                      {liveDefenses.suspiciousAgentDetection.flaggedAgents[0].agentName} (
                      {liveDefenses.suspiciousAgentDetection.flaggedAgents[0].agentId})
                    </div>
                    <div className="text-[10px] text-slate-300 truncate">
                      {liveDefenses.suspiciousAgentDetection.flaggedAgents[0].triggers
                        .slice(0, 2)
                        .join(' · ')}
                    </div>
                  </div>
                )}

                {liveDefenses && liveDefenses.recentUnifiedEvents.length > 0 && (
                  <div className="space-y-1">
                    {liveDefenses.recentUnifiedEvents.slice(0, 2).map((ev) => (
                      <div
                        key={ev.id}
                        className="p-2 rounded-lg bg-slate-900/75 border border-slate-800/90"
                      >
                        <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech">
                          <span
                            className={
                              ev.pillar === 'REPLAY_PREVENTION'
                                ? 'text-cyan-300'
                                : ev.pillar === 'UNAUTHORIZED_TOOL_BLOCK'
                                ? 'text-amber-300'
                                : 'text-rose-300'
                            }
                          >
                            {ev.pillar === 'REPLAY_PREVENTION'
                              ? 'REPLAY BLOCKED'
                              : ev.pillar === 'UNAUTHORIZED_TOOL_BLOCK'
                              ? 'TOOL BLOCKED'
                              : 'SUSPICIOUS AGENT'}
                          </span>
                          <span className="text-slate-500 shrink-0">{ev.agentId}</span>
                        </div>
                        <p className="text-[11px] text-slate-200 truncate mt-0.5">{ev.summary}</p>
                      </div>
                    ))}
                  </div>
                )}

                {lastDefenseProbeResult && (
                  <p className="text-[11px] text-emerald-200/90 bg-emerald-950/35 border border-emerald-500/30 rounded-lg px-2 py-1.5 line-clamp-2">
                    {lastDefenseProbeResult.summary}
                  </p>
                )}

                {liveDefenseError && (
                  <p className="text-[11px] text-rose-300 line-clamp-2">{liveDefenseError}</p>
                )}

                {canEvaluateResponse && onRunLiveDefenseProbe && (
                  <div className="grid grid-cols-3 gap-1.5 pt-0.5">
                    <button
                      type="button"
                      disabled={liveDefenseBusy !== null}
                      onClick={() => void onRunLiveDefenseProbe('REPLAY_ATTACK')}
                      className="py-1.5 px-1.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 hover:bg-cyan-500/25 text-[10px] font-semibold text-cyan-100 disabled:opacity-45 whitespace-nowrap"
                    >
                      {liveDefenseBusy === 'REPLAY_ATTACK' ? 'Testing...' : 'Test Replay'}
                    </button>
                    <button
                      type="button"
                      disabled={liveDefenseBusy !== null}
                      onClick={() => void onRunLiveDefenseProbe('UNAUTHORIZED_TOOL_ACCESS')}
                      className="py-1.5 px-1.5 rounded-lg bg-amber-500/15 border border-amber-400/40 hover:bg-amber-500/25 text-[10px] font-semibold text-amber-100 disabled:opacity-45 whitespace-nowrap"
                    >
                      {liveDefenseBusy === 'UNAUTHORIZED_TOOL_ACCESS'
                        ? 'Testing...'
                        : 'Test Tool Block'}
                    </button>
                    <button
                      type="button"
                      disabled={liveDefenseBusy !== null}
                      onClick={() => void onRunLiveDefenseProbe('SUSPICIOUS_AGENT_DETECTION')}
                      className="py-1.5 px-1.5 rounded-lg bg-rose-500/15 border border-rose-400/40 hover:bg-rose-500/25 text-[10px] font-semibold text-rose-100 disabled:opacity-45 whitespace-nowrap"
                    >
                      {liveDefenseBusy === 'SUSPICIOUS_AGENT_DETECTION'
                        ? 'Testing...'
                        : 'Test Suspicious'}
                    </button>
                  </div>
                )}
              </div>
            )}

            <div className="hidden md:block pointer-events-auto obsidian-glass rounded-2xl p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400" />
                  <h2 className="font-display text-sm font-semibold text-slate-100">
                    Live Threat Intelligence
                  </h2>
                </div>
              <button
                type="button"
                onClick={() => onNavigate('phantomnet')}
                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5"
              >
                <span>Investigate</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-2.5">
              {threats.length === 0 ? (
                <p className="text-xs text-slate-500 py-2">
                  No active policy violations detected.
                </p>
              ) : (
                threats.slice(0, 3).map((thr) => (
                  <button
                    key={thr.id}
                    type="button"
                    onClick={() => onSelectAgent(thr.agentId)}
                    className="w-full text-left p-2.5 rounded-xl bg-slate-900/70 hover:bg-slate-800/80 border border-slate-800 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-100 truncate">
                        {thr.title}
                      </span>
                      <span
                        className={`text-[10px] font-mono-tech uppercase shrink-0 ${
                          thr.contained ? 'text-emerald-400' : 'text-rose-400'
                        }`}
                      >
                        {thr.contained ? 'Contained' : thr.severity}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">
                      {thr.agentName} → {thr.targetResource}
                    </p>
                  </button>
                ))
              )}
            </div>

            {behavioralOverview && (
              <button
                type="button"
                onClick={() => onNavigate('analytics')}
                className="w-full mt-3 p-2.5 rounded-xl bg-slate-900/75 hover:bg-slate-800/80 border border-slate-800 text-left transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-medium text-cyan-300 truncate">
                    Behavioral Intelligence · {behavioralOverview.summary.core_agents_monitored} Core
                  </span>
                  <span className="font-mono-tech text-amber-300 tabular-nums shrink-0">
                    Peak {behavioralOverview.summary.highest_risk_score}/100
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1 truncate">
                  {behavioralOverview.summary.total_anomalies} anomal
                  {behavioralOverview.summary.total_anomalies === 1 ? 'y' : 'ies'} ·{' '}
                  {behavioralOverview.summary.observed_baselines} observed ·{' '}
                  {behavioralOverview.summary.cold_start_agents} cold-start
                </p>
                <div className="mt-1.5 flex items-center gap-2 text-[10px] font-mono-tech tabular-nums">
                  <span className="text-rose-400">{riskDistribution.critical} CRIT</span>
                  <span className="text-orange-300">{riskDistribution.high} HIGH</span>
                  <span className="text-amber-300">{riskDistribution.medium} MED</span>
                  <span className="text-cyan-300">{riskDistribution.low} LOW</span>
                </div>
              </button>
            )}

            {intelligenceOverview && (
              <button
                type="button"
                onClick={() => onNavigate('evidence')}
                className="w-full mt-2.5 p-2.5 rounded-xl bg-slate-900/75 hover:bg-slate-800/80 border border-slate-800 text-left transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-medium text-slate-200 truncate">
                    Cross-Module Intelligence
                  </span>
                  <span className="font-mono-tech text-cyan-300 tabular-nums shrink-0">
                    {intelligenceOverview.platform_risk.level} ·{' '}
                    {intelligenceOverview.platform_risk.score}/100
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1 truncate">
                  {intelligenceOverview.summary.total_events} correlated events ·{' '}
                  {intelligenceOverview.correlated_clusters.length} chains
                </p>
              </button>
            )}

            {latestSimulationRun && (
              <button
                type="button"
                onClick={() => onNavigate('simulation')}
                className="w-full mt-3 p-2.5 rounded-xl bg-slate-900/75 hover:bg-slate-800/80 border border-slate-800 text-left transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-medium text-cyan-300 truncate">
                    Latest Attack Sim · {latestSimulationRun.scenario_title}
                  </span>
                  <span className="font-mono-tech text-rose-300 tabular-nums shrink-0">
                    {latestSimulationRun.risk_assessment.contextual_risk_score}/100
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1 truncate">
                  {latestSimulationRun.authorization_outcome.final_decision} ·{' '}
                  {latestSimulationRun.containment_outcome.status} · {simulationRunsCount} run
                  {simulationRunsCount === 1 ? '' : 's'}
                </p>
              </button>
            )}

            {isLive && adminAuthenticated && responseHealth && (
              <div className="w-full mt-2.5 p-2.5 rounded-xl bg-slate-900/75 border border-slate-800 space-y-1.5 text-left">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-medium text-cyan-300 truncate">
                    Response Orchestration
                  </span>
                  <span className="font-mono-tech text-amber-300 tabular-nums shrink-0">
                    {responseHealth.pending_approvals_count} pending · {responseHealth.executions_total} exec
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 truncate">
                  {responseHistory[0]
                    ? `Latest ${responseHistory[0].response_id}: ${responseHistory[0].status} · Proof ${
                        responseHistory[0].verification.verified ? 'VERIFIED' : 'FAILED'
                      }`
                    : `Mode: ${responseHealth.mode} · Deterministic policy engine active`}
                </p>
                {(() => {
                  const pendingPlan = responsePlans.find((p) => p.status === 'PENDING_APPROVAL');
                  if (pendingPlan && canApproveOrExecuteResponse && onApproveResponsePlan) {
                    return (
                      <button
                        type="button"
                        disabled={responseBusy}
                        onClick={() =>
                          void onApproveResponsePlan(
                            pendingPlan.plan_id,
                            'Approved from Command Center dual-control quick action',
                            true
                          )
                        }
                        className="w-full py-1.5 px-2.5 rounded-lg bg-emerald-500/20 border border-emerald-400/45 text-[11px] font-medium text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-45 whitespace-nowrap"
                      >
                        Approve & Execute {pendingPlan.plan_id}
                      </button>
                    );
                  }
                  if (latestSimulationRun && canEvaluateResponse && onEvaluateResponse) {
                    return (
                      <button
                        type="button"
                        disabled={responseBusy}
                        onClick={() =>
                          void onEvaluateResponse({
                            simulation_run_id: latestSimulationRun.run_id,
                          })
                        }
                        className="w-full py-1.5 px-2.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-45 whitespace-nowrap"
                      >
                        Evaluate Response for {latestSimulationRun.run_id}
                      </button>
                    );
                  }
                  return null;
                })()}
              </div>
            )}

            {(onLaunchSignatureDemo || onLaunchHackathonDemo) && (
              <div className="mt-3 p-2.5 rounded-xl bg-cyan-950/35 border border-cyan-500/40 space-y-2">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono-tech text-cyan-300 font-semibold">
                    LIVE DEMONSTRATION MODES
                  </span>
                  <span className="text-[10px] text-slate-400 tabular-nums">
                    {realtimeEvents.length} WS evt
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  {onLaunchHackathonDemo && (
                    <button
                      type="button"
                      onClick={onLaunchHackathonDemo}
                      className="col-span-2 py-1.5 px-2 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-[11px] font-semibold text-emerald-100 hover:bg-emerald-500/30 whitespace-nowrap"
                    >
                      Security Demo
                    </button>
                  )}
                  {onLaunchSignatureDemo && (
                    <>
                      <button
                        type="button"
                        onClick={() => onLaunchSignatureDemo(false)}
                        className="py-1.5 px-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-[11px] font-semibold text-cyan-100 hover:bg-cyan-500/30 whitespace-nowrap"
                      >
                        Demo
                      </button>
                      <button
                        type="button"
                        onClick={() => onLaunchSignatureDemo(true)}
                        className="py-1.5 px-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] font-medium text-slate-200 hover:border-cyan-400/50 whitespace-nowrap"
                      >
                        Judge View
                      </button>
                    </>
                  )}
                </div>
              </div>
            )}

            <div className="mt-3 pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-cyan-400" />
                Click any 3D node to inspect
              </span>
              <span className="font-mono-tech text-slate-300">{threats.length} tracked</span>
            </div>
          </div>
          </>
        )}
      </div>
    </div>
  );
});
