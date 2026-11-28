import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileText,
  GitBranch,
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
  E2eFaultInjectionMode,
  E2eScenarioId,
  E2eScenarioMetadataOut,
  E2eStageExecutionStatus,
  E2eTrustTransactionRecordOut,
  E2eTrustVerdictOutcome,
  ResponseMode,
} from '../../types/api';
import { trustfabricApi } from '../../services/api';

interface EndToEndTrustViewProps {
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  adminAuthenticated: boolean;
  onRequestAdminModal: () => void;
  onRefreshGlobalState?: () => void;
}

const FAULT_MODES: Array<{ value: E2eFaultInjectionMode; label: string }> = [
  { value: 'ATTACK_STAGE_FAILURE', label: '1. Attack Stage Failure' },
  { value: 'DETECT_STAGE_FAILURE', label: '2. Detect Stage Failure' },
  { value: 'ANALYZE_STAGE_TIMEOUT', label: '3. Analyze Stage Timeout' },
  { value: 'DECIDE_STAGE_DENIAL', label: '4. Decide Stage Denial' },
  { value: 'RESPOND_STAGE_FAILURE', label: '5. Respond Stage Failure' },
  { value: 'PARTIAL_CONTAINMENT', label: '6. Partial Containment' },
  { value: 'VERIFY_STAGE_FAILURE', label: '7. Verify Stage Failure' },
  { value: 'PROOFLOOP_INTEGRITY_FAILURE', label: '8. ProofLoop Integrity Failure' },
  { value: 'ORACLE_ZERO_RECORDING_FAILURE', label: '9. Oracle Zero Recording Failure' },
  { value: 'REPORT_GENERATION_FAILURE', label: '10. Report Generation Failure' },
  { value: 'STATE_UNCHANGED_DESPITE_SUCCESS', label: '11. State Unchanged Despite Success' },
  { value: 'MISSING_PROOFLOOP_EVIDENCE', label: '12. Missing ProofLoop Evidence' },
  { value: 'UNRELATED_PROOFLOOP_RECORD', label: '13. Unrelated ProofLoop Record' },
  { value: 'INVALID_TRANSACTION_CORRELATION', label: '14. Invalid Transaction Correlation' },
  { value: 'DUPLICATE_EVIDENCE', label: '15. Duplicate Evidence' },
  { value: 'MISSING_EVIDENCE', label: '16. Missing Evidence' },
];

function verdictBadgeClasses(verdict: E2eTrustVerdictOutcome | null | undefined): string {
  switch (verdict) {
    case 'TRUST_VERIFIED':
    case 'ATTACK_BLOCKED_AND_VERIFIED':
    case 'ATTACK_CONTAINED_AND_VERIFIED':
      return 'bg-emerald-950/80 border-emerald-500/60 text-emerald-200';
    case 'ATTACK_DETECTED_RESPONSE_PENDING':
      return 'bg-amber-950/80 border-amber-500/60 text-amber-200';
    case 'ATTACK_DETECTED_RESPONSE_FAILED':
    case 'VERIFICATION_FAILED':
    case 'EVIDENCE_INCOMPLETE':
    case 'LIFECYCLE_INCOMPLETE':
    case 'DEMONSTRATION_FAILED':
      return 'bg-rose-950/80 border-rose-500/60 text-rose-200';
    default:
      return 'bg-slate-900 border-slate-700 text-slate-300';
  }
}

function stageBadgeClasses(status: E2eStageExecutionStatus): string {
  switch (status) {
    case 'COMPLETED':
      return 'bg-emerald-950/70 border-emerald-500/50 text-emerald-300';
    case 'FAILED':
    case 'BLOCKED':
      return 'bg-rose-950/80 border-rose-500/60 text-rose-300';
    case 'RUNNING':
      return 'bg-cyan-950/80 border-cyan-400/60 text-cyan-200';
    case 'SKIPPED':
    case 'UNAVAILABLE':
    case 'NOT_APPLICABLE':
      return 'bg-amber-950/70 border-amber-500/50 text-amber-300';
    default:
      return 'bg-slate-900/80 border-slate-800 text-slate-400';
  }
}

function isVerdictTrusted(outcome: E2eTrustVerdictOutcome): boolean {
  return (
    outcome === 'TRUST_VERIFIED' ||
    outcome === 'ATTACK_BLOCKED_AND_VERIFIED' ||
    outcome === 'ATTACK_CONTAINED_AND_VERIFIED'
  );
}

export const EndToEndTrustView: React.FC<EndToEndTrustViewProps> = ({
  apiBaseUrl,
  adminToken,
  backendConnected,
  adminAuthenticated,
  onRequestAdminModal,
  onRefreshGlobalState,
}) => {
  const [scenarios, setScenarios] = useState<E2eScenarioMetadataOut[]>([]);
  const [runs, setRuns] = useState<E2eTrustTransactionRecordOut[]>([]);
  const [activeTx, setActiveTx] = useState<E2eTrustTransactionRecordOut | null>(null);
  const [selectedScenarioId, setSelectedScenarioId] = useState<E2eScenarioId>(
    'SIM-10-COORDINATED-MULTI-STAGE'
  );
  const [responseMode, setResponseMode] = useState<ResponseMode>('POLICY_AUTHORIZED_AUTOMATION');
  const [executeContainment, setExecuteContainment] = useState<boolean>(true);
  const [authorizeSecondaryApprover, setAuthorizeSecondaryApprover] = useState<boolean>(true);
  const [authorizeFaultInjection, setAuthorizeFaultInjection] = useState<boolean>(false);
  const [faultInjectionMode, setFaultInjectionMode] = useState<E2eFaultInjectionMode | ''>('');
  const [activeSection, setActiveSection] = useState<
    'overview' | 'timeline' | 'evidence' | 'verification' | 'verdict' | 'report'
  >('overview');
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadE2eState = useCallback(async () => {
    if (!adminToken) return;
    try {
      const [scenRes, runsRes] = await Promise.all([
        trustfabricApi.listE2eScenarios(apiBaseUrl, adminToken),
        trustfabricApi.listE2eRuns(apiBaseUrl, adminToken),
      ]);
      setScenarios(scenRes.scenarios);
      setRuns(runsRes.runs);
      setActiveTx((prev) => {
        if (prev) {
          const updated = runsRes.runs.find((r) => r.transaction_id === prev.transaction_id);
          if (updated) return updated;
        }
        return runsRes.runs[0] ?? null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load E2E Trust state.');
    }
  }, [apiBaseUrl, adminToken]);

  useEffect(() => {
    if (adminToken && backendConnected) {
      void loadE2eState();
    }
  }, [adminToken, backendConnected, loadE2eState]);

  const selectedScenario = useMemo(
    () => scenarios.find((s) => s.scenario_id === selectedScenarioId) ?? scenarios[0] ?? null,
    [scenarios, selectedScenarioId]
  );

  const handleExecuteRun = async () => {
    if (!adminToken) {
      onRequestAdminModal();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const tx = await trustfabricApi.startE2eRun(
        apiBaseUrl,
        {
          scenario_id: selectedScenarioId,
          response_mode: responseMode,
          execute_containment: executeContainment,
          ...(responseMode === 'APPROVAL_REQUIRED' && authorizeSecondaryApprover
            ? {
                approver_actor_label: 'sec-approver-dualcontrol@trustfabric.local',
                approver_actor_key: 'email:sec-approver-dualcontrol@trustfabric.local',
              }
            : {}),
          fault_injection:
            authorizeFaultInjection && faultInjectionMode
              ? {
                  enabled: true,
                  authorize_fault_injection: true,
                  mode: faultInjectionMode,
                }
              : null,
        },
        adminToken
      );
      setActiveTx(tx);
      await loadE2eState();
      onRefreshGlobalState?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute E2E lifecycle.');
    } finally {
      setBusy(false);
    }
  };

  const handleCancelRun = async () => {
    if (!adminToken || !activeTx) return;
    setBusy(true);
    setError(null);
    try {
      const cancelled = await trustfabricApi.cancelE2eRun(
        apiBaseUrl,
        activeTx.transaction_id,
        'Operator explicitly cancelled E2E transaction',
        adminToken
      );
      setActiveTx(cancelled);
      await loadE2eState();
      onRefreshGlobalState?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel E2E transaction.');
    } finally {
      setBusy(false);
    }
  };

  const handleRetryRun = async (clearFaults: boolean) => {
    if (!adminToken || !activeTx) return;
    setBusy(true);
    setError(null);
    try {
      const retried = await trustfabricApi.retryE2eRun(
        apiBaseUrl,
        activeTx.transaction_id,
        {
          confirm_retry: true,
          clear_fault_injection: clearFaults,
          reason: `Operator explicitly retried transaction ${activeTx.transaction_id}`,
        },
        adminToken
      );
      setActiveTx(retried);
      await loadE2eState();
      onRefreshGlobalState?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to retry E2E transaction.');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadJsonReport = async () => {
    if (!adminToken || !activeTx) return;
    setError(null);
    try {
      const report = await trustfabricApi.getE2eReportJson(
        apiBaseUrl,
        activeTx.transaction_id,
        adminToken
      );
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeTx.transaction_id}-e2e-trust-report.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report unavailable for this transaction.');
    }
  };

  const handleDownloadHtmlReport = async () => {
    if (!adminToken || !activeTx) return;
    setError(null);
    try {
      const html = await trustfabricApi.getE2eReportHtml(
        apiBaseUrl,
        activeTx.transaction_id,
        adminToken
      );
      const blob = new Blob([html], { type: 'text/html' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeTx.transaction_id}-e2e-trust-report.html`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'HTML report unavailable for this transaction.');
    }
  };

  const orderedStages = useMemo(() => {
    if (!activeTx) return [];
    return activeTx.stage_order.map((sName) => activeTx.stages[sName]);
  }, [activeTx]);

  return (
    <div className="flex-1 min-h-0 flex flex-col lg:flex-row justify-between items-stretch gap-4">
      {/* LEFT PANEL: SCENARIO CONFIGURATION, FAULT INJECTION & TRANSACTION HISTORY */}
      <div className="pointer-events-auto w-full lg:w-[400px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden border border-slate-800/90">
        <div className="pb-3 border-b border-slate-800/80 shrink-0">
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="font-mono-tech text-cyan-400">E2E TRUST VERIFIER</span>
            <span className="font-mono-tech text-slate-400">PROCESS_LOCAL_RAM</span>
          </div>
          <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
            End-to-End Lifecycle Orchestrator
          </h2>
          <p className="text-[11px] text-slate-400 mt-0.5">
            ATTACK → DETECT → ANALYZE → DECIDE → RESPOND → VERIFY → RECORD → REPORT
          </p>
        </div>

        {!adminAuthenticated ? (
          <div className="my-auto p-4 rounded-xl bg-slate-950/80 border border-amber-500/40 text-center space-y-3">
            <Lock className="w-6 h-6 text-amber-400 mx-auto" />
            <p className="text-xs text-slate-200 font-medium">
              RBAC Authentication Required (e2e:read / e2e:run)
            </p>
            <p className="text-[11px] text-slate-400">
              Authenticate with the administrator session token to execute and verify end-to-end
              security lifecycle transactions.
            </p>
            <button
              type="button"
              onClick={onRequestAdminModal}
              className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400"
            >
              Authenticate Session
            </button>
          </div>
        ) : (
          <div className="flex-1 min-h-0 overflow-y-auto pr-1 space-y-3 mt-3">
            {/* SCENARIO SELECTOR */}
            <div className="space-y-1.5">
              <label className="text-[11px] font-mono-tech text-slate-400 uppercase">
                1. Synthetic Lifecycle Scenario
              </label>
              <select
                value={selectedScenarioId}
                onChange={(e) => {
                  setSelectedScenarioId(e.target.value as E2eScenarioId);
                  setError(null);
                }}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              >
                {scenarios.map((s) => (
                  <option key={s.scenario_id} value={s.scenario_id}>
                    {s.scenario_id} — {s.title}
                  </option>
                ))}
              </select>
              {selectedScenario && (
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 text-[11px] text-slate-300 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono-tech text-slate-400">
                    <span>Engine: {selectedScenario.source_engine}</span>
                    <span>·</span>
                    <span className="text-cyan-300">
                      Target: {selectedScenario.target_resource_code}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* RESPONSE MODE & CONTAINMENT TOGGLE */}
            <div className="space-y-1.5">
              <label className="text-[11px] font-mono-tech text-slate-400 uppercase">
                2. Per-Run Isolated Response Mode
              </label>
              <select
                value={responseMode}
                onChange={(e) => setResponseMode(e.target.value as ResponseMode)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              >
                <option value="POLICY_AUTHORIZED_AUTOMATION">
                  POLICY_AUTHORIZED_AUTOMATION (Auto-Contain)
                </option>
                <option value="APPROVAL_REQUIRED">
                  APPROVAL_REQUIRED (Dual-Control Approval Gate)
                </option>
                <option value="ADVISORY">ADVISORY (Recommend Plan Only)</option>
                <option value="MONITOR">MONITOR (Observe Only)</option>
              </select>

              <label className="flex items-center gap-2 pt-1 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={executeContainment}
                  onChange={(e) => setExecuteContainment(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-cyan-500"
                />
                <span>Execute RESPOND containment on synthetic target</span>
              </label>

              {responseMode === 'APPROVAL_REQUIRED' && executeContainment && (
                <label className="flex items-center gap-2 pt-0.5 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={authorizeSecondaryApprover}
                    onChange={(e) => setAuthorizeSecondaryApprover(e.target.checked)}
                    className="rounded border-slate-700 bg-slate-950 text-cyan-500"
                  />
                  <span>Provide distinct secondary approver for dual-control gate</span>
                </label>
              )}
            </div>

            {/* CONTROLLED FAILURE INJECTION FRAMEWORK */}
            <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-mono-tech text-amber-300 uppercase">
                  3. Failure Injection (e2e:fault_inject)
                </span>
                <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={authorizeFaultInjection}
                    onChange={(e) => {
                      setAuthorizeFaultInjection(e.target.checked);
                      if (!e.target.checked) setFaultInjectionMode('');
                    }}
                    className="rounded border-slate-700 bg-slate-950 text-amber-400"
                  />
                  <span>Enable Fault Mode</span>
                </label>
              </div>

              {authorizeFaultInjection && (
                <select
                  value={faultInjectionMode}
                  onChange={(e) =>
                    setFaultInjectionMode(e.target.value as E2eFaultInjectionMode | '')
                  }
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-amber-500/40 text-xs text-amber-100 focus:outline-none"
                >
                  <option value="">-- Select Controlled Synthetic Fault --</option>
                  {FAULT_MODES.map((fm) => (
                    <option key={fm.value} value={fm.value}>
                      {fm.label}
                    </option>
                  ))}
                </select>
              )}
              <p className="text-[10px] text-slate-400">
                Faults are strictly isolated to synthetic E2E transactions and never mutate historical
                audit records.
              </p>
            </div>

            {/* EXECUTE / CANCEL / RETRY CONTROLS */}
            <div className="space-y-2 pt-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleExecuteRun()}
                className="w-full py-2.5 px-4 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs flex items-center justify-center gap-2 transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                {busy ? 'Executing 8-Stage Lifecycle...' : 'Execute End-to-End Trust Verification'}
              </button>

              {activeTx && (
                <div className="grid grid-cols-3 gap-1.5">
                  <button
                    type="button"
                    disabled={busy || activeTx.status === 'CANCELLED'}
                    onClick={() => void handleCancelRun()}
                    className="py-1.5 px-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 disabled:opacity-40 flex items-center justify-center gap-1"
                  >
                    <XCircle className="w-3 h-3 text-rose-400" />
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleRetryRun(false)}
                    className="py-1.5 px-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 disabled:opacity-40 flex items-center justify-center gap-1"
                  >
                    <RotateCcw className="w-3 h-3 text-cyan-400" />
                    Retry Same
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleRetryRun(true)}
                    className="py-1.5 px-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-emerald-500/40 text-[11px] text-emerald-200 disabled:opacity-40 flex items-center justify-center gap-1"
                  >
                    <RefreshCw className="w-3 h-3 text-emerald-400" />
                    Clean Retry
                  </button>
                </div>
              )}
            </div>

            {error && (
              <div className="p-2.5 rounded-lg bg-rose-950/80 border border-rose-500/50 text-xs text-rose-200">
                {error}
              </div>
            )}

            {/* TRANSACTION HISTORY */}
            <div className="pt-2 border-t border-slate-800/80 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono-tech text-slate-400">
                <span>RECENT TRANSACTIONS ({runs.length})</span>
                <button
                  type="button"
                  onClick={() => void loadE2eState()}
                  className="text-cyan-400 hover:text-cyan-300"
                >
                  Refresh
                </button>
              </div>
              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {runs.length === 0 ? (
                  <p className="text-[11px] text-slate-500 py-2">
                    No E2E transactions executed in this session yet.
                  </p>
                ) : (
                  runs.map((r) => {
                    const selected = activeTx?.transaction_id === r.transaction_id;
                    const verdict = r.verdict.outcome;
                    return (
                      <button
                        key={r.transaction_id}
                        type="button"
                        onClick={() => setActiveTx(r)}
                        className={`w-full text-left p-2 rounded-lg border transition-colors ${
                          selected
                            ? 'bg-cyan-950/40 border-cyan-500/60'
                            : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono-tech text-[11px] text-cyan-300">
                            {r.transaction_id}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[9px] font-mono-tech ${verdictBadgeClasses(
                              verdict
                            )}`}
                          >
                            {verdict}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-300 truncate mt-0.5">
                          {r.scenario_title}
                        </div>
                        <div className="flex items-center justify-between text-[10px] font-mono-tech text-slate-500 mt-0.5">
                          <span>Attempt #{r.attempt_number}</span>
                          {r.fault_injection.mode && (
                            <span className="text-amber-400">Fault: {r.fault_injection.mode}</span>
                          )}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* RIGHT PANEL: 6 REQUIRED VERIFICATION SECTIONS (A-F) */}
      <div className="pointer-events-auto flex-1 min-w-0 obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden border border-slate-800/90">
        {/* TOP HEADER & SECTION NAVIGATION */}
        <div className="pb-3 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono-tech text-xs text-cyan-300">
                {activeTx ? activeTx.transaction_id : 'NO ACTIVE TRANSACTION'}
              </span>
              {activeTx?.retry_of_transaction_id && (
                <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-[10px] text-slate-300">
                  Retry of {activeTx.retry_of_transaction_id} (Attempt #{activeTx.attempt_number})
                </span>
              )}
              {activeTx?.fault_injection.mode && (
                <span className="px-2 py-0.5 rounded bg-amber-950/80 border border-amber-500/50 font-mono-tech text-[10px] text-amber-300">
                  FAULT: {activeTx.fault_injection.mode}
                </span>
              )}
            </div>
            <h3 className="font-display text-base font-semibold text-slate-100 mt-0.5">
              {activeTx ? activeTx.scenario_title : 'Select and Execute a Lifecycle Verification Run'}
            </h3>
          </div>

          {activeTx && (
            <div
              className={`px-3 py-1.5 rounded-xl border font-mono-tech text-xs font-semibold flex items-center gap-2 ${verdictBadgeClasses(
                activeTx.verdict.outcome
              )}`}
            >
              {isVerdictTrusted(activeTx.verdict.outcome) ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-rose-400" />
              )}
              <span>{activeTx.verdict.outcome}</span>
            </div>
          )}
        </div>

        {/* 6 SECTION TABS (A - F) */}
        <div className="grid grid-cols-3 sm:grid-cols-6 gap-1 p-1 mt-3 rounded-xl bg-slate-950/90 border border-slate-800 shrink-0">
          {(
            [
              ['overview', 'A. 8-Stage Lifecycle'],
              ['timeline', 'B. Live Timeline'],
              ['evidence', 'C. Evidence Graph'],
              ['verification', 'D. State Verification'],
              ['verdict', 'E. Trust Verdict'],
              ['report', 'F. Audit Report'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setActiveSection(key)}
              className={`py-1.5 px-2 rounded-lg text-[11px] font-medium transition-colors truncate ${
                activeSection === key
                  ? 'bg-cyan-500/20 text-cyan-100 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {/* CONTENT BODY */}
        {!activeTx ? (
          <div className="my-auto text-center p-8 space-y-2">
            <Zap className="w-8 h-8 text-cyan-400 mx-auto opacity-80" />
            <p className="text-sm font-medium text-slate-200">
              Ready for End-to-End Lifecycle Verification
            </p>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              Execute a synthetic scenario on the left to run all 8 backend lifecycle stages,
              verify target containment state independently, validate PROOFLOOP hash-chain linkage,
              and generate an ORACLE ZERO investigation report.
            </p>
          </div>
        ) : (
          <div className="flex-1 min-h-0 overflow-y-auto mt-3 pr-1 space-y-4">
            {/* ============================================================== */}
            {/* SECTION A: LIFECYCLE OVERVIEW (8 STAGES)                       */}
            {/* ============================================================== */}
            {activeSection === 'overview' && (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {orderedStages.map((st) => (
                    <div
                      key={st.stage}
                      className={`p-3 rounded-xl border ${stageBadgeClasses(st.status)} space-y-1.5`}
                    >
                      <div className="flex items-center justify-between text-[10px] font-mono-tech">
                        <span>
                          STAGE {st.order} · {st.stage}
                        </span>
                        <span>{st.status}</span>
                      </div>
                      <p className="text-[11px] text-slate-200 line-clamp-3">{st.summary}</p>
                      <div className="flex items-center justify-between text-[10px] font-mono-tech text-slate-400 pt-1">
                        <span>{st.duration_ms}ms</span>
                        <span>{st.evidence_ids.length} artifacts</span>
                      </div>
                      {st.failure_code && (
                        <div className="text-[10px] font-mono-tech text-rose-300 truncate">
                          Err: {st.failure_code}
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                {/* DETECTOR RESULTS STRIP */}
                {activeTx.detection && (
                  <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-200">
                        Multi-Module Detector Classification (DETECT)
                      </span>
                      <span className="text-[11px] font-mono-tech text-slate-400">
                        Target: {activeTx.target_synthetic_agent_id}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                      {activeTx.detection.detectors.map((det) => (
                        <div
                          key={det.detector}
                          className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1"
                        >
                          <div className="flex items-center justify-between text-[11px] font-mono-tech">
                            <span className="text-slate-200">{det.detector}</span>
                            <span
                              className={
                                det.status === 'TRIGGERED'
                                  ? 'text-emerald-300'
                                  : det.status === 'NOT_TRIGGERED'
                                  ? 'text-amber-300'
                                  : 'text-slate-400'
                              }
                            >
                              {det.status}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-400">{det.reason}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* ============================================================== */}
            {/* SECTION B: LIVE EXECUTION TIMELINE                             */}
            {/* ============================================================== */}
            {activeSection === 'timeline' && (
              <div className="space-y-2">
                {activeTx.timeline.map((entry) => (
                  <div
                    key={entry.event_id}
                    className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex items-start justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono-tech">
                        <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">
                          #{entry.sequence} · {entry.stage} · {entry.status}
                        </span>
                        <span className="text-slate-300">{entry.module}</span>
                        <span className="text-slate-400">{entry.title}</span>
                      </div>
                      <p className="text-xs text-slate-200">{entry.detail}</p>
                      {entry.evidence_id && (
                        <span className="inline-block px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono-tech text-[10px] text-slate-300">
                          Evidence: {entry.evidence_id}
                        </span>
                      )}
                    </div>
                    <span className="font-mono-tech text-[10px] text-slate-400 whitespace-nowrap">
                      {entry.timestamp}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {/* ============================================================== */}
            {/* SECTION C: CAUSAL EVIDENCE GRAPH & ANOMALY DETECTION           */}
            {/* ============================================================== */}
            {activeSection === 'evidence' && activeTx.evidence_completeness && (
              <div className="space-y-3">
                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <span className="text-xs font-semibold text-slate-200">
                      Causal Evidence Chain Completeness
                    </span>
                    <p className="text-[11px] text-slate-400">
                      Transaction ID: {activeTx.evidence_completeness.transaction_id} · Nodes:{' '}
                      {activeTx.evidence_completeness.total_nodes} · Valid Causal Edges:{' '}
                      {activeTx.evidence_completeness.valid_causal_edges}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 font-mono-tech text-xs">
                    <span
                      className={`px-2.5 py-1 rounded-lg border ${
                        activeTx.evidence_completeness.complete
                          ? 'bg-emerald-950/80 border-emerald-500/50 text-emerald-300'
                          : 'bg-rose-950/80 border-rose-500/50 text-rose-300'
                      }`}
                    >
                      {activeTx.evidence_completeness.complete
                        ? 'EVIDENCE COMPLETE'
                        : 'EVIDENCE INCOMPLETE'}
                    </span>
                    <span className="text-slate-300">
                      {Math.round(activeTx.evidence_completeness.completeness_score * 100)}%
                    </span>
                  </div>
                </div>

                {activeTx.evidence_completeness.anomalies.length > 0 && (
                  <div className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/50 space-y-1.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-rose-200">
                      <AlertTriangle className="w-4 h-4 text-rose-400" />
                      <span>
                        Detected Evidence Integrity Anomalies (
                        {activeTx.evidence_completeness.anomalies.length})
                      </span>
                    </div>
                    {activeTx.evidence_completeness.anomalies.map((anom, idx) => (
                      <div
                        key={`${anom.anomaly_type}-${idx}`}
                        className="p-2 rounded bg-slate-950/80 border border-rose-500/30 text-[11px] text-rose-200 font-mono-tech"
                      >
                        [{anom.severity}] {anom.anomaly_type} ({anom.stage ?? 'GLOBAL'}):{' '}
                        {anom.detail}
                      </div>
                    ))}
                  </div>
                )}

                <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-2">
                  <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    <GitBranch className="w-3.5 h-3.5 text-cyan-400" />
                    Causal Evidence Nodes ({activeTx.evidence_completeness.nodes.length})
                  </span>
                  <div className="space-y-1.5 max-h-80 overflow-y-auto">
                    {activeTx.evidence_completeness.nodes.map((n, idx) => (
                      <div
                        key={`${n.evidence_id}-${idx}`}
                        className="p-2 rounded-lg bg-slate-900/90 border border-slate-800 text-[11px] space-y-0.5"
                      >
                        <div className="flex items-center justify-between font-mono-tech text-[10px]">
                          <span className="text-cyan-300">
                            {n.stage} · {n.source_module} · {n.event_type}
                          </span>
                          <span
                            className={
                              n.provenance !== 'INVALID_PROVENANCE'
                                ? 'text-emerald-400'
                                : 'text-rose-400'
                            }
                          >
                            {n.provenance}
                          </span>
                        </div>
                        <div className="font-mono-tech text-slate-200">
                          {n.evidence_id}{' '}
                          {n.parent_evidence_id ? `← ${n.parent_evidence_id}` : '(Root)'}
                        </div>
                        <p className="text-slate-400">{n.summary}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* ============================================================== */}
            {/* SECTION D: INDEPENDENT STATE & PROOFLOOP VERIFICATION          */}
            {/* ============================================================== */}
            {activeSection === 'verification' && activeTx.verification && (
              <div className="space-y-3">
                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <span className="text-xs font-semibold text-slate-200">
                      Independent Target State & PROOFLOOP Verification
                    </span>
                    <p className="text-[11px] text-slate-400">
                      Expected: {activeTx.verification.expected_security_outcome} · Observed:{' '}
                      {activeTx.verification.observed_security_outcome}
                    </p>
                  </div>
                  <span
                    className={`px-3 py-1 rounded-lg border font-mono-tech text-xs font-semibold ${
                      activeTx.verification.overall_verified
                        ? 'bg-emerald-950/80 border-emerald-500/50 text-emerald-300'
                        : 'bg-rose-950/80 border-rose-500/50 text-rose-300'
                    }`}
                  >
                    {activeTx.verification.overall_verified
                      ? 'INDEPENDENTLY VERIFIED'
                      : 'VERIFICATION FAILED'}
                  </span>
                </div>

                <div className="space-y-2">
                  {activeTx.verification.state_checks.map((chk) => (
                    <div
                      key={chk.check_id}
                      className={`p-3 rounded-xl border ${
                        chk.passed
                          ? 'bg-slate-950/80 border-slate-800'
                          : 'bg-rose-950/50 border-rose-500/50'
                      } space-y-1`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono-tech text-xs text-cyan-300">
                          {chk.check_name} ({chk.target_type}: {chk.target_id})
                        </span>
                        <span
                          className={`font-mono-tech text-xs font-semibold ${
                            chk.passed ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {chk.passed ? 'PASS' : 'FAIL'}
                        </span>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono-tech pt-1">
                        <div className="p-2 rounded bg-slate-900/90 border border-slate-800 text-slate-300">
                          Expected: {chk.expected_state}
                        </div>
                        <div className="p-2 rounded bg-slate-900/90 border border-slate-800 text-slate-200">
                          Observed: {chk.observed_state}
                        </div>
                      </div>
                      <p className="text-[11px] text-slate-400 pt-0.5">{chk.detail}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* ============================================================== */}
            {/* SECTION E: DETERMINISTIC TRUST VERDICT                         */}
            {/* ============================================================== */}
            {activeSection === 'verdict' && (
              <div className="space-y-3">
                <div
                  className={`p-4 rounded-xl border ${verdictBadgeClasses(
                    activeTx.verdict.outcome
                  )} space-y-2`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-xs uppercase">
                      Final Deterministic Trust Verdict
                    </span>
                    <span className="font-mono-tech text-sm font-bold">
                      {activeTx.verdict.outcome}
                    </span>
                  </div>
                  <p className="text-xs font-medium">{activeTx.verdict.summary}</p>
                  <div className="space-y-1 text-xs pt-1">
                    {activeTx.verdict.reasons.map((r, i) => (
                      <p key={i}>• {r}</p>
                    ))}
                  </div>
                </div>

                {activeTx.verdict.outstanding_failures.length > 0 && (
                  <div className="p-3 rounded-xl bg-rose-950/70 border border-rose-500/50 space-y-1">
                    <span className="text-xs font-semibold text-rose-200">
                      Outstanding Verification & Lifecycle Failures
                    </span>
                    {activeTx.verdict.outstanding_failures.map((f, idx) => (
                      <p key={idx} className="text-xs font-mono-tech text-rose-300">
                        • {f}
                      </p>
                    ))}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs font-mono-tech">
                  {[
                    [
                      'All Required Stages Completed',
                      activeTx.verdict.all_required_stages_completed,
                    ],
                    [
                      'Independent State Verification Passed',
                      activeTx.verdict.independent_verification_passed,
                    ],
                    ['Causal Evidence Complete', activeTx.verdict.evidence_complete],
                  ].map(([label, ok]) => (
                    <div
                      key={String(label)}
                      className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center justify-between"
                    >
                      <span className="text-slate-300">{String(label)}</span>
                      <span className={ok ? 'text-emerald-400' : 'text-rose-400'}>
                        {ok ? 'YES' : 'NO'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* ============================================================== */}
            {/* SECTION F: INVESTIGATION REPORT & EXPORT                       */}
            {/* ============================================================== */}
            {activeSection === 'report' && (
              <div className="space-y-3">
                {!activeTx.report_generated ? (
                  <div className="p-4 rounded-xl bg-rose-950/60 border border-rose-500/50 text-xs text-rose-200">
                    Investigation report was not generated for this transaction (REPORT
                    step failed or transaction was cancelled).
                  </div>
                ) : (
                  <>
                    <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <span className="font-mono-tech text-xs text-cyan-300">
                          Report Digest: {activeTx.report_digest}
                        </span>
                        <p className="text-xs text-slate-300 mt-0.5">
                          Synthetic E2E verification report (PROCESS_LOCAL_RAM).
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleDownloadJsonReport()}
                          className="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/50 text-cyan-100 text-xs font-medium flex items-center gap-1.5"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Export JSON
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDownloadHtmlReport()}
                          className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1.5"
                        >
                          <FileText className="w-3.5 h-3.5" />
                          Export HTML
                        </button>
                      </div>
                    </div>

                    {activeTx.analysis && (
                      <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-slate-200">
                            Risk Explainability Integration
                          </span>
                          <span className="font-mono-tech text-xs text-cyan-300">
                            Composite Score: {activeTx.analysis.composite_explainable_score} (
                            {activeTx.analysis.contextual_risk_level})
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-300 space-y-0.5">
                          {activeTx.analysis.factor_explanations.slice(0, 4).map((f) => (
                            <p key={f.factor_key} className="font-mono-tech">
                              • [{f.source_engine}] {f.label} (
                              {f.weight_applied >= 0 ? '+' : ''}
                              {f.weight_applied})
                            </p>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1">
                        <span className="font-semibold text-slate-200">
                          ORACLE ZERO Audit Ledger References
                        </span>
                        <div className="flex flex-wrap gap-1 pt-1">
                          {(activeTx.oracle_recording?.oracle_evidence_ids ?? []).map((id) => (
                            <span
                              key={id}
                              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-[11px] text-cyan-300"
                            >
                              {id}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1">
                        <span className="font-semibold text-slate-200">
                          PROOFLOOP Verification Chain Records
                        </span>
                        <div className="flex flex-wrap gap-1 pt-1">
                          {(activeTx.verification?.proofloop_verification_ids ?? []).map((id) => (
                            <span
                              key={id}
                              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-[11px] text-emerald-300"
                            >
                              {id}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                  </>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
