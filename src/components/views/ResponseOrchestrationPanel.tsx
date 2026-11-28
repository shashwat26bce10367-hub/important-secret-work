import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  AttackSimulationRunOut,
  ResponseEngineHealthOut,
  ResponseEvaluatePayload,
  ResponseExecutionOut,
  ResponseMode,
  ResponsePlanOut,
  ResponsePolicyRuleOut,
  ThreatIncidentOut,
} from '../../types/api';
import type { AutonomousAgent, ModuleId } from '../../types/nexus';

interface ResponseOrchestrationPanelProps {
  responseHealth: ResponseEngineHealthOut | null;
  responseMode: ResponseMode;
  responsePolicies: ResponsePolicyRuleOut[];
  responsePlans: ResponsePlanOut[];
  responseHistory: ResponseExecutionOut[];
  responseBusy: boolean;
  responseError: string | null;
  attackRuns: AttackSimulationRunOut[];
  activeAttackRun: AttackSimulationRunOut | null;
  phantomIncidents: ThreatIncidentOut[];
  agents: AutonomousAgent[];
  backendConnected: boolean;
  adminAuthenticated: boolean;
  canConfigureResponse: boolean;
  canEvaluateResponse: boolean;
  canApproveOrExecuteResponse: boolean;
  onRequestAdminModal: () => void;
  onRefresh: () => void;
  onUpdateMode: (mode: ResponseMode, reason: string) => Promise<void>;
  onEvaluateResponse: (payload: ResponseEvaluatePayload) => Promise<ResponsePlanOut | null>;
  onApprovePlan: (
    planId: string,
    reason: string,
    executeImmediately?: boolean
  ) => Promise<void>;
  onRejectPlan: (planId: string, reason: string) => Promise<void>;
  onExecutePlan: (
    planId: string,
    options?: { reason?: string; simulateTargetMissing?: boolean }
  ) => Promise<void>;
  onNavigateModule: (mod: ModuleId) => void;
}

type ScenarioHintOption =
  | ''
  | 'COMPROMISED_CREDENTIAL'
  | 'CONFIDENTIAL_DATA_EXFILTRATION'
  | 'SUSPICIOUS_DELEGATION'
  | 'DECEPTION_TRAP_ACCESS'
  | 'COORDINATED_MULTI_AGENT_ATTACK'
  | 'HIGH_RISK_SCORE_UNCONFIRMED';

function planStatusColor(status: ResponsePlanOut['status']): string {
  switch (status) {
    case 'EXECUTED':
      return 'text-emerald-300';
    case 'APPROVED':
      return 'text-cyan-300';
    case 'PENDING_APPROVAL':
      return 'text-amber-300';
    case 'MONITOR_ONLY':
      return 'text-slate-300';
    case 'REJECTED':
    case 'FAILED':
    case 'INVALIDATED':
    case 'EXPIRED':
      return 'text-rose-400';
    default:
      return 'text-slate-400';
  }
}

function executionStatusColor(status: ResponseExecutionOut['status']): string {
  switch (status) {
    case 'SUCCEEDED':
      return 'text-emerald-300';
    case 'PARTIAL_FAILURE':
      return 'text-amber-300';
    default:
      return 'text-rose-400';
  }
}

export const ResponseOrchestrationPanel: React.FC<ResponseOrchestrationPanelProps> = ({
  responseHealth,
  responseMode,
  responsePolicies,
  responsePlans,
  responseHistory,
  responseBusy,
  responseError,
  attackRuns,
  activeAttackRun,
  phantomIncidents,
  agents,
  backendConnected,
  adminAuthenticated,
  canConfigureResponse,
  canEvaluateResponse,
  canApproveOrExecuteResponse,
  onRequestAdminModal,
  onRefresh,
  onUpdateMode,
  onEvaluateResponse,
  onApprovePlan,
  onRejectPlan,
  onExecutePlan,
  onNavigateModule,
}) => {
  const [rightTab, setRightTab] = useState<'plan' | 'execution' | 'policies'>('plan');
  const [selectedPlanId, setSelectedPlanId] = useState<string | null>(null);
  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null);

  // Mode change form
  const [pendingMode, setPendingMode] = useState<ResponseMode>(responseMode);
  const [modeReason, setModeReason] = useState<string>(
    'Operator mode adjustment for controlled demonstration'
  );

  // Evaluation form
  const [triggerKind, setTriggerKind] = useState<'simulation' | 'incident' | 'manual'>(
    activeAttackRun || attackRuns.length > 0 ? 'simulation' : 'manual'
  );
  const [selectedSimRunId, setSelectedSimRunId] = useState<string>(
    activeAttackRun?.run_id ?? attackRuns[0]?.run_id ?? ''
  );
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(
    phantomIncidents[0]?.incident_id ?? ''
  );
  const [manualAgentId, setManualAgentId] = useState<string>(
    agents[0]?.id ?? 'AGT-FIN-001'
  );
  const [scenarioHint, setScenarioHint] = useState<ScenarioHintOption>('');
  const [autoExecuteRequested, setAutoExecuteRequested] = useState<boolean>(false);
  const [aiAdvisoryNote, setAiAdvisoryNote] = useState<string>('');

  // Approval / rejection / execution controls
  const [decisionReason, setDecisionReason] = useState<string>(
    'Verified security policy trigger and dual-control authorization'
  );
  const [simulateTargetMissing, setSimulateTargetMissing] = useState<boolean>(false);
  const [localNotice, setLocalNotice] = useState<string | null>(null);

  const selectedPlan = useMemo(
    () =>
      responsePlans.find((p) => p.plan_id === selectedPlanId) ??
      responsePlans[0] ??
      null,
    [responsePlans, selectedPlanId]
  );

  const selectedExecution = useMemo(
    () =>
      responseHistory.find((e) => e.response_id === selectedExecutionId) ??
      (selectedPlan?.execution_id
        ? responseHistory.find((e) => e.response_id === selectedPlan.execution_id)
        : undefined) ??
      responseHistory[0] ??
      null,
    [responseHistory, selectedExecutionId, selectedPlan]
  );

  const handleApplyMode = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalNotice(null);
    await onUpdateMode(pendingMode, modeReason.trim());
    setLocalNotice(`Mode switched to ${pendingMode}.`);
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalNotice(null);
    const payload: ResponseEvaluatePayload = {
      auto_execute: autoExecuteRequested,
      ai_advisory_note: aiAdvisoryNote.trim() || undefined,
      scenario_hint: scenarioHint || undefined,
    };

    if (triggerKind === 'simulation') {
      const targetRunId = selectedSimRunId || activeAttackRun?.run_id || attackRuns[0]?.run_id;
      if (targetRunId) {
        payload.simulation_run_id = targetRunId;
      }
    } else if (triggerKind === 'incident') {
      const incId = selectedIncidentId || phantomIncidents[0]?.incident_id;
      if (incId) {
        payload.incident_id = incId;
      }
    } else {
      payload.agent_id = manualAgentId.trim() || undefined;
    }

    const createdPlan = await onEvaluateResponse(payload);
    if (createdPlan) {
      setSelectedPlanId(createdPlan.plan_id);
      if (createdPlan.execution_id) {
        setSelectedExecutionId(createdPlan.execution_id);
        setRightTab('execution');
      } else {
        setRightTab('plan');
      }
    }
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col lg:flex-row justify-between items-stretch gap-5">
      {/* LEFT PANEL: Mode Governance, Trigger Evaluation & Plan Queue */}
      <div className="pointer-events-auto w-full lg:w-[410px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
        <div className="pb-3 border-b border-slate-800/80 shrink-0">
          <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
            <span className="font-mono-tech text-cyan-400">
              Response Orchestration
            </span>
            <button
              type="button"
              onClick={onRefresh}
              disabled={responseBusy}
              className="text-slate-400 hover:text-cyan-300 flex items-center gap-1 transition-colors"
            >
              <RefreshCw className={`w-3 h-3 ${responseBusy ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
          <h1 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
            Automated Security Response
          </h1>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Mode: <span className="font-mono-tech text-cyan-300">{responseMode}</span> ·{' '}
            Policies: <span className="font-mono-tech tabular-nums">{responsePolicies.length}</span> ·{' '}
            Pending:{' '}
            <span className="font-mono-tech text-amber-300 tabular-nums">
              {responseHealth?.pending_approvals_count ?? 0}
            </span>
          </p>
        </div>

        <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-3 pr-1">
          {!adminAuthenticated ? (
            <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2.5 text-xs">
              <p className="text-slate-300">
                Authenticate an authorized operator session to configure response modes, evaluate
                cross-module policies, or authorize containment actions.
              </p>
              <button
                type="button"
                onClick={onRequestAdminModal}
                className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 flex items-center justify-center gap-2 whitespace-nowrap"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Unlock Operator Session</span>
              </button>
            </div>
          ) : (
            <>
              {/* 1. Response Mode Selector */}
              <form
                onSubmit={handleApplyMode}
                className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-100">Response Mode</span>
                  <span className="font-mono-tech text-[10px] text-cyan-300">
                    Active: {responseMode}
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-950/90 border border-slate-800">
                  {(
                    [
                      ['MONITOR', 'Monitor'],
                      ['APPROVAL_REQUIRED', 'Approval'],
                      ['POLICY_AUTHORIZED_AUTOMATION', 'Policy Auto'],
                    ] as Array<[ResponseMode, string]>
                  ).map(([mVal, mLabel]) => (
                    <button
                      key={mVal}
                      type="button"
                      disabled={!canConfigureResponse}
                      onClick={() => setPendingMode(mVal)}
                      className={`py-1.5 px-1.5 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                        pendingMode === mVal
                          ? 'bg-cyan-500/25 text-cyan-100'
                          : 'text-slate-400 hover:text-slate-200'
                      } disabled:opacity-50`}
                    >
                      {mLabel}
                    </button>
                  ))}
                </div>
                {canConfigureResponse ? (
                  <div className="flex items-center gap-1.5">
                    <input
                      type="text"
                      required
                      minLength={5}
                      value={modeReason}
                      onChange={(e) => setModeReason(e.target.value)}
                      placeholder="Audit reason for mode change (min 5 chars)"
                      className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-[11px] text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={
                        responseBusy ||
                        !backendConnected ||
                        modeReason.trim().length < 5
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-[11px] font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-45 whitespace-nowrap shrink-0"
                    >
                      Apply
                    </button>
                  </div>
                ) : (
                  <p className="text-[11px] text-slate-400">
                    Read-only role: mode configuration requires SECURITY_ADMIN or SUPER_ADMIN.
                  </p>
                )}
              </form>

              {/* 2. Policy Evaluation Trigger */}
              <form
                onSubmit={handleEvaluate}
                className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-100">Evaluate Security Response</span>
                  <span className="font-mono-tech text-[10px] text-slate-400">
                    Deterministic
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-950/90 border border-slate-800">
                  {(
                    [
                      ['simulation', 'Attack Run'],
                      ['incident', 'Incident'],
                      ['manual', 'Agent Target'],
                    ] as const
                  ).map(([kind, label]) => (
                    <button
                      key={kind}
                      type="button"
                      onClick={() => setTriggerKind(kind)}
                      className={`py-1 px-2 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                        triggerKind === kind
                          ? 'bg-slate-800 text-cyan-200'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {triggerKind === 'simulation' && (
                  <select
                    value={selectedSimRunId || activeAttackRun?.run_id || attackRuns[0]?.run_id || ''}
                    onChange={(e) => setSelectedSimRunId(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-[11px] text-slate-100"
                  >
                    {attackRuns.length === 0 ? (
                      <option value="">No attack simulation runs recorded yet</option>
                    ) : (
                      attackRuns.map((r) => (
                        <option key={r.run_id} value={r.run_id}>
                          {r.run_id} · {r.scenario_title} ({r.attacker.agent_id})
                        </option>
                      ))
                    )}
                  </select>
                )}

                {triggerKind === 'incident' && (
                  <select
                    value={selectedIncidentId || phantomIncidents[0]?.incident_id || ''}
                    onChange={(e) => setSelectedIncidentId(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-[11px] text-slate-100"
                  >
                    {phantomIncidents.length === 0 ? (
                      <option value="">No PHANTOMNET incidents open</option>
                    ) : (
                      phantomIncidents.map((inc) => (
                        <option key={inc.incident_id} value={inc.incident_id}>
                          {inc.incident_id} · {inc.agent_id} ({inc.severity})
                        </option>
                      ))
                    )}
                  </select>
                )}

                {triggerKind === 'manual' && (
                  <select
                    value={manualAgentId}
                    onChange={(e) => setManualAgentId(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-[11px] text-slate-100"
                  >
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.id} · {a.name} ({a.status})
                      </option>
                    ))}
                  </select>
                )}

                <div className="grid grid-cols-1 gap-1.5">
                  <select
                    value={scenarioHint}
                    onChange={(e) => setScenarioHint(e.target.value as ScenarioHintOption)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-[11px] text-slate-200"
                  >
                    <option value="">Auto-classify from backend telemetry</option>
                    <option value="COMPROMISED_CREDENTIAL">
                      Scenario A: Compromised Credential
                    </option>
                    <option value="CONFIDENTIAL_DATA_EXFILTRATION">
                      Scenario B: Confidential Data Exfiltration
                    </option>
                    <option value="SUSPICIOUS_DELEGATION">
                      Scenario C: Suspicious Delegation
                    </option>
                    <option value="DECEPTION_TRAP_ACCESS">
                      Scenario D: Decoy Resource Access
                    </option>
                    <option value="COORDINATED_MULTI_AGENT_ATTACK">
                      Scenario E: Coordinated Multi-Agent Attack
                    </option>
                    <option value="HIGH_RISK_SCORE_UNCONFIRMED">
                      Safeguard Test: High Risk Score Unconfirmed
                    </option>
                  </select>

                  <input
                    type="text"
                    value={aiAdvisoryNote}
                    onChange={(e) => setAiAdvisoryNote(e.target.value)}
                    placeholder="Optional AI advisory note (non-authorizing)"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-[11px] text-slate-100"
                  />
                </div>

                {responseMode === 'POLICY_AUTHORIZED_AUTOMATION' &&
                  canApproveOrExecuteResponse && (
                    <label className="flex items-center justify-between gap-2 text-[11px] text-slate-300 cursor-pointer">
                      <span>Auto-execute if deterministic policy permits</span>
                      <input
                        type="checkbox"
                        checked={autoExecuteRequested}
                        onChange={(e) => setAutoExecuteRequested(e.target.checked)}
                        className="accent-cyan-400"
                      />
                    </label>
                  )}

                <button
                  type="submit"
                  disabled={
                    responseBusy ||
                    !backendConnected ||
                    !canEvaluateResponse ||
                    (triggerKind === 'simulation' && attackRuns.length === 0) ||
                    (triggerKind === 'incident' && phantomIncidents.length === 0)
                  }
                  className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-45 flex items-center justify-center gap-1.5 whitespace-nowrap"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>
                    {canEvaluateResponse
                      ? responseBusy
                        ? 'Evaluating...'
                        : 'Evaluate Automated Response'
                      : 'Evaluate Locked (Analyst+)'}
                  </span>
                </button>
              </form>
            </>
          )}

          {/* 3. Response Plans Queue */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span className="font-medium text-slate-200">
                Response Plans ({responsePlans.length})
              </span>
              <span className="font-mono-tech text-[10px]">Dual-Control Queue</span>
            </div>

            {responsePlans.length === 0 ? (
              <p className="text-[11px] text-slate-500 py-3 text-center bg-slate-900/40 rounded-xl border border-slate-800/70">
                No response plans evaluated yet. Run an attack simulation or evaluate a target.
              </p>
            ) : (
              responsePlans.slice(0, 12).map((plan) => {
                const isSelected = selectedPlan?.plan_id === plan.plan_id;
                return (
                  <button
                    key={plan.plan_id}
                    type="button"
                    onClick={() => {
                      setSelectedPlanId(plan.plan_id);
                      if (plan.execution_id) {
                        setSelectedExecutionId(plan.execution_id);
                      }
                      setRightTab('plan');
                    }}
                    className={`w-full text-left p-2.5 rounded-xl border transition-colors ${
                      isSelected
                        ? 'bg-cyan-950/45 border-cyan-400/60'
                        : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono-tech text-cyan-300 truncate">
                        {plan.plan_id}
                      </span>
                      <span
                        className={`font-mono-tech text-[10px] font-semibold shrink-0 ${planStatusColor(
                          plan.status
                        )}`}
                      >
                        {plan.status}
                      </span>
                    </div>
                    <p className="text-xs font-medium text-slate-100 mt-0.5 truncate">
                      {plan.policy_decision.scenario_classification} ·{' '}
                      {plan.target.agent_id ?? 'PLATFORM'}
                    </p>
                    <div className="flex items-center gap-2 text-[10px] font-mono-tech text-slate-400 mt-1">
                      <span>{plan.mode_at_creation}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {plan.planned_actions.length} actions
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{plan.is_synthetic_trigger ? 'SYNTHETIC' : 'OPERATIONAL'}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {(responseError || localNotice) && (
            <div
              className={`p-2.5 rounded-lg border text-[11px] ${
                responseError
                  ? 'bg-rose-950/45 border-rose-500/40 text-rose-200'
                  : 'bg-emerald-950/35 border-emerald-500/40 text-emerald-200'
              }`}
            >
              {responseError || localNotice}
            </div>
          )}
        </div>
      </div>

      {/* RIGHT PANEL: Plan Explainability, Dual-Control Approval, Execution & PROOFLOOP/ORACLE */}
      <div className="pointer-events-auto w-full lg:w-[460px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
        <div className="pb-2.5 border-b border-slate-800/80 shrink-0">
          <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
            <span className="font-mono-tech text-cyan-300">
              {selectedPlan ? selectedPlan.plan_id : 'POLICY & VERIFICATION CONSOLE'}
            </span>
            <span className="font-mono-tech text-emerald-300">
              Integrity: {responseHealth?.cross_module_integrity_status ?? 'INTACT'}
            </span>
          </div>
          <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5 truncate">
            {selectedPlan
              ? `${selectedPlan.policy_decision.scenario_classification} · ${selectedPlan.status}`
              : 'Cross-Module Response Decision & Verification'}
          </h2>
        </div>

        {/* Right Tabs */}
        <div className="flex items-center gap-4 pt-2 pb-2 border-b border-slate-800/70 shrink-0 text-xs">
          <button
            type="button"
            onClick={() => setRightTab('plan')}
            className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
              rightTab === 'plan'
                ? 'border-cyan-400 text-cyan-200'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Plan & Approval
          </button>
          <button
            type="button"
            onClick={() => setRightTab('execution')}
            className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
              rightTab === 'execution'
                ? 'border-cyan-400 text-cyan-200'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Execution & Proof ({responseHistory.length})
          </button>
          <button
            type="button"
            onClick={() => setRightTab('policies')}
            className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
              rightTab === 'policies'
                ? 'border-cyan-400 text-cyan-200'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Policies ({responsePolicies.length})
          </button>
        </div>

        {/* Scrollable Right Body */}
        <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-3 pr-1">
          {rightTab === 'plan' && (
            <>
              {!selectedPlan ? (
                <p className="text-xs text-slate-400 py-8 text-center">
                  Select or evaluate a response plan to inspect deterministic policy reasoning,
                  bounded action scope, and dual-control authorization.
                </p>
              ) : (
                <>
                  {/* Policy Decision Summary */}
                  <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">
                        Deterministic Policy Decision
                      </span>
                      <span
                        className={`font-mono-tech text-[10px] font-semibold ${planStatusColor(
                          selectedPlan.status
                        )}`}
                      >
                        {selectedPlan.status}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-200 leading-relaxed">
                      {selectedPlan.policy_decision.rationale}
                    </p>
                    <div className="grid grid-cols-2 gap-1.5 pt-1 text-[10px] font-mono-tech text-slate-400">
                      <div>
                        Permitting:{' '}
                        <span className="text-cyan-300">
                          {selectedPlan.policy_decision.permitting_policy_id ?? 'NONE'}
                        </span>
                      </div>
                      <div>
                        Blocking:{' '}
                        <span className="text-rose-300">
                          {selectedPlan.policy_decision.blocking_policy_id ?? 'NONE'}
                        </span>
                      </div>
                      <div>
                        AI Can Authorize:{' '}
                        <span className="text-emerald-300">FALSE (ENFORCED)</span>
                      </div>
                      <div>
                        Binding Digest:{' '}
                        <span className="text-slate-300">
                          {selectedPlan.binding_digest.slice(0, 12)}...
                        </span>
                      </div>
                    </div>
                    {selectedPlan.policy_decision.high_risk_score_alone_blocked && (
                      <p className="text-[11px] text-amber-200 bg-amber-950/35 border border-amber-500/35 rounded-lg p-2">
                        Safeguard Active: High risk score without confirmed violation cannot
                        suspend agents or revoke credentials.
                      </p>
                    )}
                    {selectedPlan.policy_decision.real_entity_protected_from_synthetic && (
                      <p className="text-[11px] text-emerald-200 bg-emerald-950/30 border border-emerald-500/35 rounded-lg p-2">
                        Synthetic Isolation Enforced: Synthetic trigger cannot mutate operational
                        real agents.
                      </p>
                    )}
                  </div>

                  {/* Planned Actions */}
                  <div className="space-y-1.5">
                    <p className="text-[11px] font-medium text-slate-300">
                      Bounded Action Plan ({selectedPlan.planned_actions.length})
                    </p>
                    {selectedPlan.planned_actions.map((act, idx) => (
                      <div
                        key={`${act.action_id}-${idx}`}
                        className="p-2.5 rounded-xl bg-slate-900/65 border border-slate-800 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono-tech text-[11px] text-cyan-300">
                            {act.action_id}
                          </span>
                          <span className="font-mono-tech text-[10px] text-slate-400">
                            {act.module} · {act.target_id}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-300">{act.why_selected}</p>
                      </div>
                    ))}
                  </div>

                  {/* Why Rejected / Safeguards */}
                  {selectedPlan.policy_decision.why_rejected.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-[11px] font-medium text-rose-300">
                        Rejected / Blocked Actions (
                        {selectedPlan.policy_decision.why_rejected.length})
                      </p>
                      {selectedPlan.policy_decision.why_rejected.map((rej, idx) => (
                        <div
                          key={`${rej.action_id}-${idx}`}
                          className="p-2.5 rounded-xl bg-rose-950/25 border border-rose-500/35 text-[11px] space-y-0.5"
                        >
                          <div className="font-mono-tech text-rose-300">
                            {rej.action_id} · {rej.reason_code}
                          </div>
                          <p className="text-slate-300">{rej.reason}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Dual-Control Approval / Execution Controls */}
                  {selectedPlan.status === 'PENDING_APPROVAL' && (
                    <div className="p-3 rounded-xl bg-slate-950/85 border border-amber-500/40 space-y-2.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-amber-200">
                          Human Authorization Required
                        </span>
                        <span className="font-mono-tech text-[10px] text-slate-400">
                          Requested by {selectedPlan.requested_by_actor}
                        </span>
                      </div>
                      {canApproveOrExecuteResponse ? (
                        <>
                          <input
                            type="text"
                            minLength={5}
                            value={decisionReason}
                            onChange={(e) => setDecisionReason(e.target.value)}
                            placeholder="Authorization or rejection reason (min 5 chars)"
                            className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-100"
                          />
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              disabled={responseBusy || decisionReason.trim().length < 5}
                              onClick={async () => {
                                await onApprovePlan(
                                  selectedPlan.plan_id,
                                  decisionReason.trim(),
                                  true
                                );
                                setRightTab('execution');
                              }}
                              className="flex-1 py-2 px-3 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-[11px] font-semibold text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-45 whitespace-nowrap"
                            >
                              Approve & Execute
                            </button>
                            <button
                              type="button"
                              disabled={responseBusy || decisionReason.trim().length < 5}
                              onClick={() =>
                                void onApprovePlan(
                                  selectedPlan.plan_id,
                                  decisionReason.trim(),
                                  false
                                )
                              }
                              className="py-2 px-2.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-45 whitespace-nowrap"
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              disabled={responseBusy || decisionReason.trim().length < 5}
                              onClick={() =>
                                void onRejectPlan(
                                  selectedPlan.plan_id,
                                  decisionReason.trim()
                                )
                              }
                              className="py-2 px-2.5 rounded-lg bg-rose-500/15 border border-rose-500/40 text-[11px] font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-45 whitespace-nowrap"
                            >
                              Reject
                            </button>
                          </div>
                        </>
                      ) : (
                        <p className="text-[11px] text-slate-400">
                          SECURITY_ADMIN or SUPER_ADMIN role required to approve or reject plans.
                        </p>
                      )}
                    </div>
                  )}

                  {selectedPlan.status === 'APPROVED' && canApproveOrExecuteResponse && (
                    <div className="p-3 rounded-xl bg-slate-950/85 border border-cyan-500/40 space-y-2 text-xs">
                      <label className="flex items-center justify-between gap-2 text-[11px] text-slate-300 cursor-pointer">
                        <span>Simulate missing target (verify honest failure path)</span>
                        <input
                          type="checkbox"
                          checked={simulateTargetMissing}
                          onChange={(e) => setSimulateTargetMissing(e.target.checked)}
                          className="accent-rose-400"
                        />
                      </label>
                      <button
                        type="button"
                        disabled={responseBusy}
                        onClick={async () => {
                          await onExecutePlan(selectedPlan.plan_id, {
                            reason: decisionReason.trim(),
                            simulateTargetMissing,
                          });
                          setRightTab('execution');
                        }}
                        className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-45"
                      >
                        Execute Approved Plan & Verify Post-State
                      </button>
                    </div>
                  )}
                </>
              )}
            </>
          )}

          {rightTab === 'execution' && (
            <>
              {responseHistory.length === 0 ? (
                <p className="text-xs text-slate-400 py-8 text-center">
                  No automated or approved response executions recorded yet.
                </p>
              ) : (
                <>
                  {responseHistory.length > 1 && (
                    <select
                      value={selectedExecution?.response_id ?? ''}
                      onChange={(e) => setSelectedExecutionId(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-[11px] text-slate-100"
                    >
                      {responseHistory.map((ex) => (
                        <option key={ex.response_id} value={ex.response_id}>
                          {ex.response_id} · {ex.status} · {ex.target.agent_id ?? 'PLATFORM'}
                        </option>
                      ))}
                    </select>
                  )}

                  {selectedExecution && (
                    <div className="space-y-3 text-xs">
                      {/* Execution Header */}
                      <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono-tech text-cyan-300">
                            {selectedExecution.response_id}
                          </span>
                          <span
                            className={`font-mono-tech font-semibold ${executionStatusColor(
                              selectedExecution.status
                            )}`}
                          >
                            {selectedExecution.status}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono-tech text-slate-400 flex flex-wrap gap-x-3 gap-y-1">
                          <span>Plan: {selectedExecution.plan_id}</span>
                          <span>Mode: {selectedExecution.execution_mode}</span>
                          <span>Actor: {selectedExecution.executed_by_actor}</span>
                        </div>
                        {selectedExecution.failure_summary && (
                          <div className="p-2 rounded-lg bg-rose-950/40 border border-rose-500/40 text-[11px] text-rose-200 flex items-start gap-2">
                            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" />
                            <span>{selectedExecution.failure_summary}</span>
                          </div>
                        )}
                      </div>

                      {/* Action Outcomes */}
                      <div className="space-y-1.5">
                        <p className="text-[11px] font-medium text-slate-300">
                          Module Enforcement Results (
                          {selectedExecution.action_results.length})
                        </p>
                        {selectedExecution.action_results.map((res, idx) => (
                          <div
                            key={`${res.action_id}-${idx}`}
                            className="p-2.5 rounded-xl bg-slate-900/65 border border-slate-800 space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono-tech text-[11px] text-slate-100 flex items-center gap-1.5">
                                {res.status === 'SUCCEEDED' ||
                                res.status === 'SKIPPED_IDEMPOTENT' ? (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                                ) : res.status === 'BLOCKED' ? (
                                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                                ) : (
                                  <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                                )}
                                <span>{res.action_id}</span>
                              </span>
                              <span
                                className={`font-mono-tech text-[10px] ${
                                  res.status === 'SUCCEEDED'
                                    ? 'text-emerald-300'
                                    : res.status === 'SKIPPED_IDEMPOTENT'
                                    ? 'text-cyan-300'
                                    : 'text-rose-300'
                                }`}
                              >
                                {res.status}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-300">{res.detail}</p>
                            {res.produced_record_ids.length > 0 && (
                              <p className="text-[10px] font-mono-tech text-slate-400 truncate">
                                Records: {res.produced_record_ids.join(', ')}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>

                      {/* PROOFLOOP Post-State Verification */}
                      <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100 flex items-center gap-1.5">
                            <ShieldCheck className="w-4 h-4 text-cyan-400" />
                            <span>PROOFLOOP Post-State Verification</span>
                          </span>
                          <span
                            className={`font-mono-tech text-[10px] font-semibold ${
                              selectedExecution.verification.verified
                                ? 'text-emerald-300'
                                : 'text-rose-300'
                            }`}
                          >
                            {selectedExecution.verification.verified ? 'VERIFIED' : 'FAILED'}
                          </span>
                        </div>
                        <div className="space-y-1">
                          {selectedExecution.verification.post_state_checks.map((chk, idx) => (
                            <div
                              key={`${chk.check_name}-${idx}`}
                              className="flex items-center justify-between gap-2 text-[11px] font-mono-tech"
                            >
                              <span className="text-slate-300 truncate">
                                {chk.check_name} ({chk.target_id})
                              </span>
                              <span
                                className={
                                  chk.passed ? 'text-emerald-300' : 'text-rose-300'
                                }
                              >
                                {chk.actual}
                              </span>
                            </div>
                          ))}
                        </div>
                        <div className="pt-2 border-t border-slate-800/80 text-[10px] font-mono-tech text-slate-400 space-y-0.5">
                          <div>
                            PROOFLOOP:{' '}
                            {selectedExecution.verification.proofloop_verification_id ?? 'N/A'} ·{' '}
                            {selectedExecution.verification.proofloop_status}
                          </div>
                          <div>
                            ORACLE ZERO:{' '}
                            {selectedExecution.evidence_bundle.oracle_evidence_ids.join(', ') ||
                              'Pending'}
                          </div>
                          <div>
                            Audit Records:{' '}
                            {selectedExecution.evidence_bundle.audit_record_ids.join(', ')}
                          </div>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        <button
                          type="button"
                          onClick={() => onNavigateModule('proofloop')}
                          className="py-2 px-3 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 whitespace-nowrap"
                        >
                          Open ProofLoop
                        </button>
                        <button
                          type="button"
                          onClick={() => onNavigateModule('evidence')}
                          className="py-2 px-3 rounded-lg bg-indigo-500/15 border border-indigo-400/40 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25 whitespace-nowrap"
                        >
                          Open Oracle Vault
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </>
          )}

          {rightTab === 'policies' && (
            <div className="space-y-2 text-xs">
              {responsePolicies.map((pol) => (
                <div
                  key={pol.policy_id}
                  className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech text-[11px] text-cyan-300">
                      {pol.policy_id}
                    </span>
                    <span className="font-mono-tech text-[10px] text-slate-400">
                      {pol.requires_human_approval_for_operational
                        ? 'Operational Approval Req.'
                        : 'Safeguard'}
                    </span>
                  </div>
                  <p className="font-semibold text-slate-100">{pol.name}</p>
                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    {pol.description}
                  </p>
                  <div className="text-[10px] font-mono-tech text-slate-400 pt-1">
                    Actions: {pol.recommended_actions.join(' · ') || 'NONE (BLOCK MUTATIONS)'}
                  </div>
                </div>
              ))}

              <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1 text-[11px] text-slate-400">
                <div className="flex items-center gap-1.5 text-slate-200 font-medium">
                  <Clock className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Deterministic Execution Safeguards</span>
                </div>
                <p>Default startup mode is MONITOR (read-only).</p>
                <p>AI advisory notes cannot authorize containment or policy overrides.</p>
                <p>Synthetic triggers never mutate operational real agents.</p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
