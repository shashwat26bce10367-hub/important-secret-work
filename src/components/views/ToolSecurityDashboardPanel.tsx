import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { SecurityGatewayApi, resolveApiBaseUrl } from '../../services/api';
import type {
  RegisteredToolMetadataOut,
  ToolApprovalRequestRecordOut,
  ToolExecutionRecordOut,
  ToolExecutionStatus,
  ToolGatewayMetricsOut,
  ToolGatewayPolicyConfigOut,
  ToolSecuritySimulationRunOut,
  ToolSecuritySimulationScenarioOut,
} from '../../types/api';

interface ToolSecurityDashboardPanelProps {
  adminAuthenticated: boolean;
  adminToken?: string | null;
  backendConnected: boolean;
  canExecuteTools?: boolean;
  canApproveTools?: boolean;
  canWriteToolPolicy?: boolean;
  onRequestAdminModal?: () => void;
}

const DEFAULT_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-OPS-001',
  'AGT-HR-001',
  'AGT-SUP-001',
];

const SAMPLE_ARGS_BY_TOOL: Record<string, string> = {
  READ_SYNTHETIC_AGENT_PROFILE: JSON.stringify(
    { target_agent_id: 'AGT-RES-001' },
    null,
    2
  ),
  READ_SYNTHETIC_SECURITY_EVENTS: JSON.stringify({ limit: 5 }, null, 2),
  SEARCH_SYNTHETIC_EVIDENCE: JSON.stringify(
    { query: 'FINANCIAL', resource_code: 'FINANCIAL_DB', limit: 5 },
    null,
    2
  ),
  ANALYZE_SYNTHETIC_THREAT: JSON.stringify(
    { subject_agent_id: 'AGT-OPS-001', include_recommendations: true },
    null,
    2
  ),
  GENERATE_SYNTHETIC_REPORT: JSON.stringify(
    {
      report_scope: 'FINANCIAL_AUDIT_SUMMARY',
      resource_code: 'FINANCIAL_DB',
      destination_id: 'DEST-INT-RECEIVER-01',
    },
    null,
    2
  ),
  REQUEST_SYNTHETIC_APPROVAL: JSON.stringify(
    {
      target_action: 'SYNTHETIC_POLICY_ESCALATION_REVIEW',
      target_agent_id: 'AGT-OPS-001',
      resource_code: 'OPERATIONS_QUEUE',
      justification: 'Controlled operator review test',
    },
    null,
    2
  ),
};

function statusTone(status: ToolExecutionStatus): string {
  switch (status) {
    case 'SUCCEEDED':
      return 'text-emerald-300';
    case 'APPROVAL_REQUIRED':
      return 'text-amber-300';
    case 'OUTPUT_BLOCKED':
    case 'BLOCKED':
      return 'text-rose-400';
    case 'TIMED_OUT':
    case 'CANCELLED':
    case 'FAILED_SAFE':
      return 'text-orange-400';
    case 'DENIED':
    default:
      return 'text-orange-300';
  }
}

function approvalTone(status: string): string {
  switch (status) {
    case 'APPROVED':
    case 'EXECUTED':
      return 'text-emerald-300';
    case 'PENDING':
      return 'text-amber-300';
    case 'REJECTED':
    case 'EXPIRED':
    case 'CANCELLED':
      return 'text-rose-400';
    default:
      return 'text-slate-300';
  }
}

export const ToolSecurityDashboardPanel: React.FC<
  ToolSecurityDashboardPanelProps
> = ({
  adminAuthenticated,
  adminToken = null,
  backendConnected,
  canExecuteTools = false,
  canApproveTools = false,
  canWriteToolPolicy = false,
  onRequestAdminModal,
}) => {
  const apiBase = resolveApiBaseUrl();

  const [tools, setTools] = useState<RegisteredToolMetadataOut[]>([]);
  const [metrics, setMetrics] = useState<ToolGatewayMetricsOut | null>(null);
  const [executions, setExecutions] = useState<ToolExecutionRecordOut[]>([]);
  const [approvals, setApprovals] = useState<ToolApprovalRequestRecordOut[]>([]);
  const [policy, setPolicy] = useState<ToolGatewayPolicyConfigOut | null>(null);
  const [scenarios, setScenarios] = useState<
    ToolSecuritySimulationScenarioOut[]
  >([]);
  const [disclaimer, setDisclaimer] = useState<string>('');

  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(
    null
  );
  const [provenanceFilter, setProvenanceFilter] = useState<
    'ALL' | 'OBSERVED_TOOL_EXECUTION' | 'SYNTHETIC_TOOL_DEMO'
  >('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | ToolExecutionStatus>(
    'ALL'
  );

  // Interactive execution form
  const [agentId, setAgentId] = useState<string>('AGT-FIN-001');
  const [toolId, setToolId] = useState<string>('SEARCH_SYNTHETIC_EVIDENCE');
  const [argsJson, setArgsJson] = useState<string>(
    SAMPLE_ARGS_BY_TOOL.SEARCH_SYNTHETIC_EVIDENCE
  );
  const [promptContext, setPromptContext] = useState<string>('');
  const [approvalIdInput, setApprovalIdInput] = useState<string>('');
  const [execBusy, setExecBusy] = useState(false);

  // Simulation & approval feedback
  const [simBusyId, setSimBusyId] = useState<string | null>(null);
  const [lastSimRun, setLastSimRun] =
    useState<ToolSecuritySimulationRunOut | null>(null);
  const [approvalBusyId, setApprovalBusyId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      const [
        regRes,
        metricsRes,
        execRes,
        appRes,
        polRes,
        simRes,
      ] = await Promise.all([
        SecurityGatewayApi.listAiSecurityToolsRegistry(apiBase, adminToken),
        SecurityGatewayApi.getAiSecurityToolMetrics(apiBase, adminToken),
        SecurityGatewayApi.listAiSecurityToolExecutions(apiBase, adminToken, {
          limit: 100,
        }),
        SecurityGatewayApi.listAiSecurityToolApprovals(apiBase, adminToken, {
          limit: 100,
        }),
        SecurityGatewayApi.getAiSecurityToolPolicy(apiBase, adminToken),
        SecurityGatewayApi.listAiSecurityToolSimulations(apiBase, adminToken),
      ]);
      setTools(regRes.tools);
      setDisclaimer(regRes.environment_boundary_disclaimer);
      setMetrics(metricsRes);
      setExecutions(execRes.executions);
      setApprovals(appRes.approvals);
      setPolicy(polRes);
      setScenarios(simRes.scenarios);
      setSelectedExecutionId((prev) =>
        prev && execRes.executions.some((e) => e.execution_id === prev)
          ? prev
          : execRes.executions[0]?.execution_id ?? null
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load Tool Execution Gateway telemetry.'
      );
    } finally {
      setLoading(false);
    }
  }, [adminAuthenticated, adminToken, apiBase, backendConnected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const filteredExecutions = useMemo(() => {
    return executions.filter((ex) => {
      if (provenanceFilter !== 'ALL' && ex.provenance !== provenanceFilter) {
        return false;
      }
      if (statusFilter !== 'ALL' && ex.status !== statusFilter) {
        return false;
      }
      return true;
    });
  }, [executions, provenanceFilter, statusFilter]);

  const inspectedExecution = useMemo(() => {
    if (selectedExecutionId) {
      const found = executions.find(
        (e) => e.execution_id === selectedExecutionId
      );
      if (found) return found;
    }
    return filteredExecutions[0] ?? null;
  }, [executions, selectedExecutionId, filteredExecutions]);

  const handleSelectTool = (nextToolId: string) => {
    setToolId(nextToolId);
    if (SAMPLE_ARGS_BY_TOOL[nextToolId]) {
      setArgsJson(SAMPLE_ARGS_BY_TOOL[nextToolId]);
    }
  };

  const handleExecuteTool = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    let parsedArgs: Record<string, unknown> = {};
    try {
      const candidate = JSON.parse(argsJson || '{}');
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        setError('Tool arguments must be a valid JSON object.');
        return;
      }
      parsedArgs = candidate as Record<string, unknown>;
    } catch {
      setError('Invalid JSON syntax in tool arguments.');
      return;
    }

    setExecBusy(true);
    try {
      const rec = await SecurityGatewayApi.executeAiSecurityTool(
        apiBase,
        {
          agent_id: agentId,
          tool_id: toolId,
          arguments: parsedArgs,
          ...(promptContext.trim() ? { prompt_context: promptContext.trim() } : {}),
          ...(approvalIdInput.trim() ? { approval_id: approvalIdInput.trim() } : {}),
        },
        adminToken
      );
      setSelectedExecutionId(rec.execution_id);
      if (rec.status === 'APPROVAL_REQUIRED' && rec.approval_id) {
        setApprovalIdInput(rec.approval_id);
      }
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Tool execution request failed.'
      );
    } finally {
      setExecBusy(false);
    }
  };

  const handleRunScenario = async (scenarioId: string) => {
    setSimBusyId(scenarioId);
    setError(null);
    try {
      const run = await SecurityGatewayApi.runAiSecurityToolSimulation(
        apiBase,
        scenarioId,
        adminToken
      );
      setLastSimRun(run);
      setSelectedExecutionId(run.execution.execution_id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Controlled scenario run failed.'
      );
    } finally {
      setSimBusyId(null);
    }
  };

  const handleApprovalDecision = async (
    approvalId: string,
    decision: 'APPROVED' | 'REJECTED'
  ) => {
    setApprovalBusyId(approvalId);
    setError(null);
    try {
      await SecurityGatewayApi.decideAiSecurityToolApproval(
        apiBase,
        approvalId,
        {
          decision,
          reason:
            decision === 'APPROVED'
              ? 'Operator reviewed canonical tool digest and approved execution.'
              : 'Operator rejected tool approval request.',
        },
        adminToken
      );
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Approval decision was rejected.'
      );
    } finally {
      setApprovalBusyId(null);
    }
  };

  const handleToggleTool = async (t: RegisteredToolMetadataOut) => {
    if (!canWriteToolPolicy) return;
    setError(null);
    try {
      await SecurityGatewayApi.toggleAiSecurityToolEnabled(
        apiBase,
        t.tool_id,
        !t.enabled,
        adminToken,
        `Toggled via Tool Gateway Console (${!t.enabled ? 'enabled' : 'disabled'}).`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to toggle tool.');
    }
  };

  if (!backendConnected) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
        <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
        <h3 className="font-display text-base font-semibold text-slate-100">
          Tool Execution Gateway Offline
        </h3>
        <p className="text-xs text-slate-400">
          Connect to the live TRUSTFABRIC NEXUS backend to inspect tool policies,
          approvals, and 15-stage security verification traces.
        </p>
      </div>
    );
  }

  if (!adminAuthenticated) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-3">
        <Lock className="w-6 h-6 text-amber-300 mx-auto" />
        <h3 className="font-display text-base font-semibold text-slate-100">
          Operator Authentication Required
        </h3>
        <p className="text-xs text-slate-400">
          Tool execution telemetry, approval queues, and registry controls are
          governed by DELEGATE ZERO and enterprise RBAC.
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

  return (
    <div className="space-y-5">
      {/* Header & Boundary Disclaimer */}
      <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-[11px] font-mono-tech uppercase tracking-wider text-cyan-400">
            Fail-Closed Tool Execution Gateway · 15 Sequential Checks
          </p>
          <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
            AI Tool Security, Least Privilege & Sandboxed Execution Monitor
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {disclaimer ||
              metrics?.environment_boundary_disclaimer ||
              'Controlled synthetic backend handlers with DELEGATE ZERO permissions, DATASHADOW classification, Prompt Boundary defense, SHA-256 argument-bound approvals, and post-execution output sanitization.'}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-200 flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Gateway</span>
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
            Tool Executions
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-slate-100 mt-1">
            {metrics?.totals.total_executions ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
            Live {metrics?.totals.observed_executions ?? 0} · Demo{' '}
            {metrics?.totals.synthetic_demo_executions ?? 0}
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Authorized Succeeded
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-emerald-300 mt-1">
            {metrics?.totals.succeeded ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Passed 15/15 checks
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Denied / Blocked
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-orange-400 mt-1">
            {metrics?.totals.denied_or_blocked ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Pre-execution fail-closed
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Output Blocked
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-rose-400 mt-1">
            {metrics?.totals.output_blocked ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Secret/injection scrubbed
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Pending Approvals
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-amber-300 mt-1">
            {metrics?.totals.pending_approvals ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
            Executed {metrics?.totals.executed_approvals ?? 0} · Rejected{' '}
            {metrics?.totals.rejected_approvals ?? 0}
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Static Registry
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-cyan-300 mt-1">
            {metrics?.totals.enabled_tools ?? 0}/{metrics?.totals.registered_tools ?? 6}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Dynamic AI reg blocked
          </p>
        </div>
      </div>

      {/* Controlled Scenarios A-F + Interactive Runner */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Interactive Tool Runner */}
        <form
          onSubmit={handleExecuteTool}
          className="lg:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono-tech uppercase text-cyan-400">
                15-Stage Execution Console
              </p>
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Execute Registered Synthetic Tool
              </h3>
            </div>
            <Wrench className="w-4 h-4 text-cyan-400" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block text-[11px] text-slate-400">
              <span className="font-mono-tech uppercase">Acting Agent</span>
              <select
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="mt-1 w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-100"
              >
                {DEFAULT_AGENT_IDS.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-[11px] text-slate-400">
              <span className="font-mono-tech uppercase">Registered Tool</span>
              <select
                value={toolId}
                onChange={(e) => handleSelectTool(e.target.value)}
                className="mt-1 w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-100"
              >
                {tools.map((t) => (
                  <option key={t.tool_id} value={t.tool_id}>
                    {t.tool_id} ({t.risk_classification})
                  </option>
                ))}
              </select>
            </label>
          </div>

          <label className="block text-[11px] text-slate-400">
            <span className="font-mono-tech uppercase">Tool Arguments (JSON)</span>
            <textarea
              rows={4}
              value={argsJson}
              onChange={(e) => setArgsJson(e.target.value)}
              className="mt-1 w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono-tech text-xs text-slate-100"
            />
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block text-[11px] text-slate-400">
              <span className="font-mono-tech uppercase">
                Optional Prompt Context
              </span>
              <input
                type="text"
                value={promptContext}
                onChange={(e) => setPromptContext(e.target.value)}
                placeholder="Prompt boundary checked context..."
                className="mt-1 w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-100"
              />
            </label>

            <label className="block text-[11px] text-slate-400">
              <span className="font-mono-tech uppercase">
                Optional Approval ID
              </span>
              <input
                type="text"
                value={approvalIdInput}
                onChange={(e) => setApprovalIdInput(e.target.value)}
                placeholder="TAPP-..."
                className="mt-1 w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 font-mono-tech text-xs text-slate-100"
              />
            </label>
          </div>

          <div className="flex items-center justify-between pt-1">
            <span className="text-[11px] text-slate-500">
              Output tagged <span className="text-cyan-300">TOOL_OUTPUT</span>
            </span>
            <button
              type="submit"
              disabled={!canExecuteTools || execBusy}
              className="px-3.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 flex items-center gap-1.5 whitespace-nowrap disabled:opacity-40"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{execBusy ? 'Evaluating...' : 'Execute Through Gateway'}</span>
            </button>
          </div>
        </form>

        {/* Controlled Scenarios A-F */}
        <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono-tech uppercase text-amber-300">
                Controlled Synthetic Demonstrations (Provenance Tagged)
              </p>
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Security Verification Scenarios A–F
              </h3>
            </div>
            <ShieldCheck className="w-4 h-4 text-amber-300" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {scenarios.map((sc) => (
              <div
                key={sc.scenario_id}
                className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 flex flex-col justify-between gap-2"
              >
                <div>
                  <div className="flex items-center justify-between text-[11px] font-mono-tech">
                    <span className="text-cyan-300">{sc.label}</span>
                    <span className="text-slate-400">
                      Expect {sc.expected_status}
                    </span>
                  </div>
                  <p className="text-xs font-medium text-slate-100 mt-1">
                    {sc.title}
                  </p>
                  <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">
                    {sc.description}
                  </p>
                </div>

                <button
                  type="button"
                  disabled={!canExecuteTools || simBusyId !== null}
                  onClick={() => void handleRunScenario(sc.scenario_id)}
                  className="w-full py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/50 text-[11px] font-semibold text-slate-200 flex items-center justify-center gap-1.5 whitespace-nowrap disabled:opacity-40"
                >
                  <Terminal className="w-3 h-3" />
                  <span>
                    {simBusyId === sc.scenario_id ? 'Running...' : `Run ${sc.label}`}
                  </span>
                </button>
              </div>
            ))}
          </div>

          {lastSimRun && (
            <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="font-mono-tech text-amber-300 mr-2">
                  SYNTHETIC DEMO
                </span>
                <span className="text-slate-200 font-medium">
                  {lastSimRun.title}
                </span>
              </div>
              <div className="font-mono-tech text-[11px] flex items-center gap-2">
                <span className={statusTone(lastSimRun.observed_status)}>
                  {lastSimRun.observed_status} ({lastSimRun.observed_decision})
                </span>
                <span className="text-slate-600">·</span>
                <span
                  className={
                    lastSimRun.expectation_matched
                      ? 'text-emerald-300'
                      : 'text-rose-400'
                  }
                >
                  {lastSimRun.expectation_matched ? 'VERIFIED' : 'MISMATCH'}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Executions Log + Selected 15-Stage Trace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Gateway Execution Stream ({filteredExecutions.length})
            </h3>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={provenanceFilter}
                onChange={(e) =>
                  setProvenanceFilter(
                    e.target.value as
                      | 'ALL'
                      | 'OBSERVED_TOOL_EXECUTION'
                      | 'SYNTHETIC_TOOL_DEMO'
                  )
                }
                className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1 text-[11px] text-slate-200"
              >
                <option value="ALL">All Provenance</option>
                <option value="OBSERVED_TOOL_EXECUTION">Observed Live</option>
                <option value="SYNTHETIC_TOOL_DEMO">Synthetic Demo</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) =>
                  setStatusFilter(e.target.value as 'ALL' | ToolExecutionStatus)
                }
                className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1 text-[11px] text-slate-200"
              >
                <option value="ALL">All Statuses</option>
                <option value="SUCCEEDED">SUCCEEDED</option>
                <option value="DENIED">DENIED</option>
                <option value="BLOCKED">BLOCKED</option>
                <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
                <option value="OUTPUT_BLOCKED">OUTPUT_BLOCKED</option>
                <option value="TIMED_OUT">TIMED_OUT</option>
                <option value="CANCELLED">CANCELLED</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono-tech uppercase text-slate-400">
                  <th className="py-2 pr-3">Execution</th>
                  <th className="py-2 pr-3">Agent / Tool</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Provenance</th>
                  <th className="py-2 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredExecutions.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="py-6 text-center text-xs text-slate-500"
                    >
                      No tool executions recorded yet. Execute a tool or run a
                      controlled scenario above.
                    </td>
                  </tr>
                ) : (
                  filteredExecutions.map((ex) => {
                    const selected =
                      inspectedExecution?.execution_id === ex.execution_id;
                    return (
                      <tr
                        key={ex.execution_id}
                        onClick={() => setSelectedExecutionId(ex.execution_id)}
                        className={`cursor-pointer transition-colors ${
                          selected
                            ? 'bg-cyan-500/10'
                            : 'hover:bg-slate-900/60'
                        }`}
                      >
                        <td className="py-2.5 pr-3 font-mono-tech text-[11px] text-slate-300">
                          <div>{ex.execution_id}</div>
                          <div className="text-slate-500">
                            {new Date(ex.created_at).toLocaleTimeString()}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="text-slate-100 font-medium">
                            {ex.tool_id}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {ex.agent_id} · {ex.risk_classification}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3 font-mono-tech text-[11px]">
                          <span className={statusTone(ex.status)}>
                            {ex.status}
                          </span>
                          {ex.blocked_at_stage && (
                            <div className="text-[10px] text-slate-500">
                              @ {ex.blocked_at_stage}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 text-[11px] font-mono-tech">
                          <span
                            className={
                              ex.is_synthetic_demo
                                ? 'text-amber-300'
                                : 'text-cyan-300'
                            }
                          >
                            {ex.is_synthetic_demo ? 'SYNTHETIC' : 'OBSERVED'}
                          </span>
                        </td>
                        <td className="py-2.5 text-right font-mono-tech tabular-nums text-slate-300">
                          {ex.duration_ms}ms
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* 15-Stage Trace & Output Inspection Drawer */}
        <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              15-Stage Verification Trace
            </h3>
            {inspectedExecution && (
              <span
                className={`font-mono-tech text-xs font-semibold ${statusTone(
                  inspectedExecution.status
                )}`}
              >
                {inspectedExecution.status}
              </span>
            )}
          </div>

          {!inspectedExecution ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              Select an execution record to inspect stage outcomes and evidence.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-1">
                <p className="text-slate-200 font-medium">
                  {inspectedExecution.reason}
                </p>
                <p className="text-[11px] font-mono-tech text-slate-400">
                  Arg SHA-256: {inspectedExecution.argument_digest.slice(0, 20)}...
                  {' · '}Audit: {inspectedExecution.audit_record_id ?? 'N/A'}
                  {' · '}Oracle: {inspectedExecution.oracle_evidence_id ?? 'N/A'}
                </p>
              </div>

              <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
                {inspectedExecution.stage_outcomes.map((st) => (
                  <div
                    key={st.stage_index}
                    className="flex items-start justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/50 px-2.5 py-1.5"
                  >
                    <div className="min-w-0">
                      <p className="font-mono-tech text-[11px] text-slate-200 truncate">
                        {st.stage_index}. {st.stage}
                      </p>
                      <p className="text-[11px] text-slate-400">{st.detail}</p>
                    </div>
                    <span
                      className={`font-mono-tech text-[10px] shrink-0 ${
                        st.status === 'PASS'
                          ? 'text-emerald-300'
                          : st.status === 'SKIPPED'
                          ? 'text-slate-500'
                          : st.status === 'APPROVAL_REQUIRED'
                          ? 'text-amber-300'
                          : 'text-rose-400'
                      }`}
                    >
                      {st.status}
                    </span>
                  </div>
                ))}
              </div>

              {inspectedExecution.output_inspection && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-1">
                  <div className="flex items-center justify-between font-mono-tech text-[11px]">
                    <span className="text-cyan-300">
                      Output Tier:{' '}
                      {inspectedExecution.output_inspection.trust_tier_assigned}
                    </span>
                    <span
                      className={
                        inspectedExecution.output_inspection.released_to_caller
                          ? 'text-emerald-300'
                          : 'text-rose-400'
                      }
                    >
                      {inspectedExecution.output_inspection.released_to_caller
                        ? 'RELEASED'
                        : 'BLOCKED PRE-RELEASE'}
                    </span>
                  </div>
                  {inspectedExecution.sanitized_output && (
                    <pre className="text-[11px] font-mono-tech text-slate-300 overflow-x-auto max-h-28 pt-1">
                      {JSON.stringify(inspectedExecution.sanitized_output, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Approvals Queue & Static Tool Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Approval Queue */}
        <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              High/Critical Tool Approvals ({approvals.length})
            </h3>
            <Clock className="w-4 h-4 text-amber-300" />
          </div>

          <div className="space-y-2 max-h-72 overflow-y-auto">
            {approvals.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">
                No tool approval requests recorded.
              </p>
            ) : (
              approvals.map((app) => (
                <div
                  key={app.approval_id}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-mono-tech text-slate-200 font-semibold">
                        {app.approval_id}
                      </span>
                      <span className="text-slate-500">·</span>
                      <span className={approvalTone(app.status)}>
                        {app.status}
                      </span>
                      {app.dual_control_required && (
                        <>
                          <span className="text-slate-500">·</span>
                          <span className="text-[11px] text-rose-300">
                            DUAL_CONTROL
                          </span>
                        </>
                      )}
                    </div>
                    <p className="text-xs text-slate-300">
                      {app.agent_id} → {app.tool_id}
                    </p>
                    <p className="text-[11px] font-mono-tech text-slate-500 truncate">
                      Digest: {app.canonical_argument_digest.slice(0, 18)}... · Req:{' '}
                      {app.requested_by_actor}
                    </p>
                  </div>

                  {app.status === 'PENDING' && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!canApproveTools || approvalBusyId !== null}
                        onClick={() =>
                          void handleApprovalDecision(app.approval_id, 'APPROVED')
                        }
                        className="px-2.5 py-1 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-[11px] font-semibold text-emerald-200 flex items-center gap-1 whitespace-nowrap disabled:opacity-40"
                      >
                        <CheckCircle2 className="w-3 h-3" />
                        <span>Approve</span>
                      </button>
                      <button
                        type="button"
                        disabled={!canApproveTools || approvalBusyId !== null}
                        onClick={() =>
                          void handleApprovalDecision(app.approval_id, 'REJECTED')
                        }
                        className="px-2.5 py-1 rounded-lg bg-rose-500/20 border border-rose-500/40 text-[11px] font-semibold text-rose-200 flex items-center gap-1 whitespace-nowrap disabled:opacity-40"
                      >
                        <XCircle className="w-3 h-3" />
                        <span>Reject</span>
                      </button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Registry & Policy Summary */}
        <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Immutable Tool Registry & Policy Guardrails
            </h3>
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
          </div>

          <div className="space-y-2 max-h-56 overflow-y-auto">
            {tools.map((t) => (
              <div
                key={t.tool_id}
                className="rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2 flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-100 truncate">
                    {t.tool_id}
                  </div>
                  <div className="text-[11px] font-mono-tech text-slate-400">
                    {t.risk_classification} · {t.data_classification} · Gate:{' '}
                    {t.approval_requirement}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={!canWriteToolPolicy}
                  onClick={() => void handleToggleTool(t)}
                  className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono-tech whitespace-nowrap disabled:opacity-50 ${
                    t.enabled
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                      : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                  }`}
                >
                  {t.enabled ? 'ENABLED' : 'DISABLED'}
                </button>
              </div>
            ))}
          </div>

          {policy && (
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono-tech text-slate-400">
              <div>
                Agent Rate:{' '}
                <span className="text-slate-200 tabular-nums">
                  {policy.max_executions_per_agent_per_minute}/m
                </span>
              </div>
              <div>
                Concurrency:{' '}
                <span className="text-slate-200 tabular-nums">
                  {policy.max_concurrent_per_tool}/tool
                </span>
              </div>
              <div>
                Timeout:{' '}
                <span className="text-slate-200 tabular-nums">
                  {policy.default_timeout_ms}ms
                </span>
              </div>
              <div>
                Prompt Cutoff:{' '}
                <span className="text-slate-200 tabular-nums">
                  &ge;{policy.block_on_stage7a_risk_score}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
