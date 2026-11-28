import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileSearch,
  GitBranch,
  KeyRound,
  Lock,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
  Zap,
} from 'lucide-react';
import { SecurityGatewayApi } from '../../services/api';
import type { RealtimeConnectionStatus } from '../../services/agentRealtimeClient';
import type {
  AgentRuntimeTaskOut,
  DeterministicEnforcementActionOut,
  EnterpriseRole,
  RiskExplainabilityRecordOut,
  TaskSecurityDecisionChainOut,
  UnifiedAgentRiskAssessmentOut,
  UnifiedAiRiskOverviewOut,
  UnifiedEnforcementDecisionRecordOut,
  UnifiedRiskClassificationOut,
  UnifiedThreatCampaignOut,
} from '../../types/api';

export interface UnifiedAIRiskIntelligenceViewProps {
  apiBaseUrl: string;
  adminToken: string | null;
  rbacRole?: EnterpriseRole | null;
  isReadOnlyOperator?: boolean;
  canAssess?: boolean;
  canInvestigate?: boolean;
  canEnforce?: boolean;
  canApprove?: boolean;
  canReport?: boolean;
  selectedAgentId?: string | null;
  runtimeTasks?: AgentRuntimeTaskOut[];
  wsStatus?: RealtimeConnectionStatus;
  onSelectAgent?: (agentId: string) => void;
  onRequestAdminModal?: () => void;
}

const CLASSIFICATION_STYLES: Record<UnifiedRiskClassificationOut, string> = {
  LOW: 'text-emerald-300 border-emerald-500/40 bg-emerald-950/40',
  GUARDED: 'text-cyan-300 border-cyan-500/40 bg-cyan-950/40',
  ELEVATED: 'text-amber-300 border-amber-500/40 bg-amber-950/40',
  HIGH: 'text-orange-300 border-orange-500/40 bg-orange-950/40',
  CRITICAL: 'text-rose-300 border-rose-500/50 bg-rose-950/50',
};

const ENFORCEMENT_ACTIONS: DeterministicEnforcementActionOut[] = [
  'ALLOW',
  'ALLOW_WITH_MONITORING',
  'REQUIRE_REVIEW',
  'REQUIRE_DUAL_APPROVAL',
  'DENY',
  'QUARANTINE',
  'CONTAIN',
  'REVOKE_CREDENTIAL',
  'SUSPEND_AGENT',
];

export const UnifiedAIRiskIntelligenceView: React.FC<
  UnifiedAIRiskIntelligenceViewProps
> = ({
  apiBaseUrl,
  adminToken,
  rbacRole = null,
  isReadOnlyOperator = false,
  canAssess = false,
  canInvestigate = false,
  canEnforce = false,
  canApprove = false,
  canReport = false,
  selectedAgentId,
  runtimeTasks = [],
  wsStatus = 'DISCONNECTED',
  onSelectAgent,
  onRequestAdminModal,
}) => {
  const [overview, setOverview] = useState<UnifiedAiRiskOverviewOut | null>(null);
  const [includeSynthetic, setIncludeSynthetic] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);

  const [focusedAgentId, setFocusedAgentId] = useState<string | null>(
    selectedAgentId ?? null,
  );
  const [focusedCampaignId, setFocusedCampaignId] = useState<string | null>(null);
  const [explanation, setExplanation] =
    useState<RiskExplainabilityRecordOut | null>(null);
  const [requestAiNarrative, setRequestAiNarrative] = useState<boolean>(false);

  // Phase D: Live 10-Gate Task Security Decision Chain state
  const [selectedChainTaskId, setSelectedChainTaskId] = useState<string>('');
  const [taskDecisionChain, setTaskDecisionChain] =
    useState<TaskSecurityDecisionChainOut | null>(null);
  const [chainLoading, setChainLoading] = useState<boolean>(false);
  const [chainError, setChainError] = useState<string | null>(null);

  const [selectedEnforcementAction, setSelectedEnforcementAction] =
    useState<DeterministicEnforcementActionOut>('CONTAIN');
  const [enforcementReason, setEnforcementReason] = useState<string>(
    'Unified deterministic risk policy enforcement',
  );
  const [approvalDecisionNote, setApprovalDecisionNote] = useState<string>(
    'Authenticated dual-control operator review completed',
  );
  const [campaignInvestigationNote, setCampaignInvestigationNote] =
    useState<string>('');
  const [exportedReportPreview, setExportedReportPreview] = useState<string | null>(
    null,
  );

  const effectiveReadOnly =
    isReadOnlyOperator || rbacRole === 'AUDITOR' || rbacRole === 'VIEWER';
  const allowAssess = Boolean(adminToken) && canAssess && !effectiveReadOnly;
  const allowInvestigate =
    Boolean(adminToken) && canInvestigate && !effectiveReadOnly;
  const allowEnforce = Boolean(adminToken) && canEnforce && !effectiveReadOnly;
  const allowApprove = Boolean(adminToken) && canApprove && !effectiveReadOnly;
  const allowReport = Boolean(adminToken) && canReport && rbacRole !== 'VIEWER';

  const isUnauthenticatedOrRestricted = !adminToken || rbacRole === 'VIEWER';

  const loadOverview = useCallback(async () => {
    if (!adminToken || rbacRole === 'VIEWER') {
      setOverview(null);
      setExplanation(null);
      setLoading(false);
      return;
    }

    setLoading(true);
    setErrorMessage(null);
    try {
      const data = await SecurityGatewayApi.getAiRiskOverview(
        apiBaseUrl,
        includeSynthetic,
        adminToken,
      );
      setOverview(data);
      const firstAgent = data.agents[0]?.agentId ?? null;
      setFocusedAgentId((prev) =>
        prev && data.agents.some((a) => a.agentId === prev) ? prev : firstAgent,
      );
      if (data.campaigns.length > 0) {
        setFocusedCampaignId((prev) =>
          prev && data.campaigns.some((c) => c.campaignId === prev)
            ? prev
            : data.campaigns[0].campaignId,
        );
      }
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Failed to load Unified AI Risk overview.',
      );
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, includeSynthetic, adminToken, rbacRole]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const activeAssessment: UnifiedAgentRiskAssessmentOut | null =
    overview?.agents.find((a) => a.agentId === focusedAgentId) ??
    overview?.agents[0] ??
    null;

  const activeCampaign: UnifiedThreatCampaignOut | null =
    overview?.campaigns.find((c) => c.campaignId === focusedCampaignId) ??
    overview?.campaigns[0] ??
    null;

  useEffect(() => {
    if (!activeAssessment || !adminToken || rbacRole === 'VIEWER') {
      setExplanation(null);
      return;
    }
    setSelectedEnforcementAction(activeAssessment.deterministicPolicyDecision);
    void SecurityGatewayApi.getAiRiskExplanation(
      apiBaseUrl,
      activeAssessment.assessmentId,
      requestAiNarrative,
      adminToken,
    )
      .then((exp) => setExplanation(exp))
      .catch(() => {
        setExplanation(null);
      });
  }, [
    apiBaseUrl,
    adminToken,
    rbacRole,
    activeAssessment?.assessmentId,
    activeAssessment?.deterministicPolicyDecision,
    requestAiNarrative,
  ]);

  const handleRunFullAssessmentAndCorrelation = async () => {
    if (!allowAssess) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      await SecurityGatewayApi.runAiRiskAssessments(
        apiBaseUrl,
        {
          includeSynthetic,
          includeAiAdvisory: requestAiNarrative,
        },
        adminToken,
      );
      const corr = await SecurityGatewayApi.runAiRiskCorrelation(
        apiBaseUrl,
        { includeSynthetic },
        adminToken,
      );
      await loadOverview();
      setActionFeedback(
        `Persisted deterministic risk assessments and executed causal correlation (${corr.campaignsCount} campaign(s), status=${corr.status}).`,
      );
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Failed to run assessment & correlation.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleEvaluateEnforcement = async () => {
    if (!activeAssessment || !allowEnforce) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const dec = await SecurityGatewayApi.evaluateAiRiskEnforcement(
        apiBaseUrl,
        {
          agentId: activeAssessment.agentId,
          assessmentId: activeAssessment.assessmentId,
          campaignId: activeAssessment.correlatedCampaignIds[0],
          requestedAction: selectedEnforcementAction,
          reason: enforcementReason,
          policyVersion: overview?.policyConfig.policyVersion,
        },
        adminToken,
      );
      await loadOverview();
      setActionFeedback(
        `Evaluated enforcement decision ${dec.decisionId}: action=${dec.selectedAction} (${dec.executionResult.status}, approval=${dec.approvalReferences.status}).`,
      );
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to evaluate enforcement.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleApproveDecision = async (
    decision: UnifiedEnforcementDecisionRecordOut,
  ) => {
    if (!allowApprove) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const res = await SecurityGatewayApi.approveAiRiskEnforcement(
        apiBaseUrl,
        decision.decisionId,
        {
          approvalReason:
            approvalDecisionNote.trim() ||
            'Authenticated secondary operator dual-control approval',
          bindingDigest: decision.approvalReferences.bindingDigest,
        },
        adminToken,
      );
      await loadOverview();
      setActionFeedback(res.message);
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Authenticated dual-control approval failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleRejectDecision = async (
    decision: UnifiedEnforcementDecisionRecordOut,
  ) => {
    if (!allowApprove) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const res = await SecurityGatewayApi.rejectAiRiskEnforcement(
        apiBaseUrl,
        decision.decisionId,
        {
          reason:
            approvalDecisionNote.trim() ||
            'Enforcement decision rejected by secondary operator',
        },
        adminToken,
      );
      await loadOverview();
      setActionFeedback(res.message);
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Decision rejection failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleExecuteDecision = async (
    decision: UnifiedEnforcementDecisionRecordOut,
  ) => {
    if (!allowEnforce) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const res = await SecurityGatewayApi.executeAiRiskEnforcement(
        apiBaseUrl,
        {
          decisionId: decision.decisionId,
          reason: decision.decisionReason,
          policyVersion: decision.policyVersion,
        },
        adminToken,
      );
      await loadOverview();
      setActionFeedback(res.message);
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Enforcement execution failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleReverifyDecision = async (decisionId: string) => {
    if (!allowEnforce) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const rep = await SecurityGatewayApi.verifyAiRiskEnforcement(
        apiBaseUrl,
        decisionId,
        adminToken,
      );
      await loadOverview();
      setActionFeedback(
        `Closed-loop verification ${rep.verificationId} on ${decisionId}: ${rep.status} (${rep.stateChecks.filter((c) => c.passed).length}/${rep.stateChecks.length} state checks passed).`,
      );
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Independent verification failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleInvestigateCampaign = async () => {
    if (!activeCampaign || !allowInvestigate) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const updated = await SecurityGatewayApi.investigateAiRiskCampaign(
        apiBaseUrl,
        activeCampaign.campaignId,
        {
          investigatorNotes:
            campaignInvestigationNote.trim() ||
            'Investigated causal chain and verified evidence links.',
          statusTransition: 'INVESTIGATING',
        },
        adminToken,
      );
      setCampaignInvestigationNote('');
      await loadOverview();
      setActionFeedback(
        `Campaign ${updated.campaignId} updated to ${updated.status} (${updated.investigationNotes.length} note(s)).`,
      );
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Campaign investigation failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleExportReport = async (
    targetType: 'AGENT' | 'CAMPAIGN',
    targetId: string,
    format: 'JSON' | 'HTML',
  ) => {
    if (!allowReport) return;
    setLoading(true);
    setActionFeedback(null);
    setErrorMessage(null);
    try {
      const res = await SecurityGatewayApi.generateAiRiskReport(
        apiBaseUrl,
        {
          targetType,
          targetId,
          format,
          includeSynthetic,
        },
        adminToken,
      );
      if (format === 'HTML' && res.html) {
        setExportedReportPreview(res.html);
        const blob = new Blob([res.html], { type: 'text/html' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `trustfabric-stage7f-report-${targetId}.html`;
        a.click();
        URL.revokeObjectURL(url);
      } else {
        const pretty = JSON.stringify(res.report, null, 2);
        setExportedReportPreview(pretty);
        const blob = new Blob([pretty], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `trustfabric-stage7f-report-${targetId}.json`;
        a.click();
        URL.revokeObjectURL(url);
      }
      setActionFeedback(
        `Generated 14-section ${format} Investigation Report for ${targetType} ${targetId}.`,
      );
    } catch (err) {
      setActionFeedback(null);
      setErrorMessage(
        err instanceof Error ? err.message : 'Report generation failed.',
      );
    } finally {
      setLoading(false);
    }
  };

  const posture = overview?.posture;

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-24 px-6 overflow-y-auto text-slate-100">
      <div className="mx-auto max-w-[1440px] space-y-4">
        {/* Header & Controls */}
        <div className="obsidian-glass rounded-2xl border border-cyan-500/30 bg-[#0A101D]/95 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
              <Shield className="h-4 w-4" />
              <span>
                UNIFIED AI RISK INTELLIGENCE, CORRELATION &amp; DETERMINISTIC
                ENFORCEMENT
              </span>
            </div>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-white">
              Unified AI Security Command &amp; Closed-Loop Verification Center
            </h2>
            <p className="text-xs text-slate-400">
              Deterministic 10-factor agent risk scoring, 12-pattern causal
              attack correlation, authenticated RBAC dual-control enforcement,
              and independent PROOFLOOP + ORACLE ZERO canonical verification.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {rbacRole && (
              <span className="border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-mono text-cyan-300">
                ROLE: {rbacRole}
                {effectiveReadOnly ? ' (READ-ONLY)' : ''}
              </span>
            )}

            <label className="flex items-center gap-2 border border-slate-700 bg-slate-900/80 px-3 py-1.5 text-xs font-mono text-slate-300">
              <input
                type="checkbox"
                checked={includeSynthetic}
                onChange={(e) => setIncludeSynthetic(e.target.checked)}
                disabled={isUnauthenticatedOrRestricted}
                className="accent-cyan-400"
              />
              <span>INCLUDE SYNTHETIC DEMO TELEMETRY</span>
            </label>

            {allowAssess && (
              <button
                type="button"
                onClick={() => void handleRunFullAssessmentAndCorrelation()}
                disabled={loading}
                className="flex items-center gap-1.5 border border-cyan-400/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-mono uppercase tracking-wider text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
              >
                <Zap className="h-3.5 w-3.5" />
                <span>Run Unified Risk &amp; Correlation</span>
              </button>
            )}

            {!isUnauthenticatedOrRestricted && (
              <button
                type="button"
                onClick={() => void loadOverview()}
                disabled={loading}
                className="flex items-center gap-1.5 border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-mono uppercase text-slate-200 hover:border-cyan-500/40"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                />
                <span>Refresh</span>
              </button>
            )}
          </div>
        </div>

        {rbacRole === 'AUDITOR' && (
          <div className="mt-3 border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-xs font-mono text-amber-200">
            [READ-ONLY AUDITOR MODE] Enforcement evaluation, dual-control
            approval, execution, and mutation controls are hidden and rejected
            by backend RBAC. Report export and forensic inspection remain
            available.
          </div>
        )}

        {errorMessage && (
          <div className="mt-3 border border-rose-500/50 bg-rose-950/40 px-3 py-2 text-xs font-mono text-rose-200">
            [ERROR] {errorMessage}
          </div>
        )}
        {actionFeedback && !errorMessage && (
          <div className="mt-3 border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs font-mono text-emerald-200">
            [VERIFIED] {actionFeedback}
          </div>
        )}
      </div>

      {/* Authentication / RBAC Gate for Unauthenticated or VIEWER */}
      {isUnauthenticatedOrRestricted ? (
        <div className="border border-amber-500/40 bg-[#0A101D]/95 p-6 text-center font-mono">
          <KeyRound className="mx-auto mb-2 h-6 w-6 text-amber-300" />
          <div className="text-sm font-bold text-white">
            AUTHENTICATION REQUIRED / ACCESS RESTRICTED
          </div>
          <p className="mx-auto mt-1 max-w-2xl text-xs text-slate-400">
            {rbacRole === 'VIEWER'
              ? 'Your current operator role (VIEWER) is not authorized to read privileged AI risk telemetry or execute enforcement actions. Sign in with an authorized SECURITY_ANALYST, AUDITOR, SECURITY_ADMIN, or SUPER_ADMIN identity.'
              : 'Unified AI Risk Intelligence requires an authenticated operator session. No live security metrics are displayed prior to verified authentication.'}
          </p>
          {onRequestAdminModal && (
            <button
              type="button"
              onClick={onRequestAdminModal}
              className="mt-4 border border-cyan-400/50 bg-cyan-500/15 px-4 py-2 text-xs uppercase tracking-wider text-cyan-200 hover:bg-cyan-500/25"
            >
              Authenticate Operator Session
            </button>
          )}
        </div>
      ) : loading && !overview ? (
        <div className="border border-slate-800 bg-[#0A101D] p-6 text-center text-xs font-mono text-cyan-300">
          Loading authoritative Unified AI Risk telemetry from backend...
        </div>
      ) : !overview ? (
        <div className="border border-rose-500/40 bg-[#0A101D] p-6 text-center text-xs font-mono text-rose-200">
          [UNAVAILABLE] Unified AI Risk backend telemetry is currently unavailable. No
          fallback or hard-coded live metrics are displayed.
        </div>
      ) : (
        <>
          {/* PANEL 1: Global Risk Overview */}
          {posture && (
            <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Platform Posture Score
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-cyan-300">
                  {posture.overallPostureScore !== null
                    ? `${posture.overallPostureScore}/100`
                    : 'UNKNOWN'}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-300">
                  {posture.overallPostureClassification}
                </div>
              </div>

              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  High / Critical Agents
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-rose-400">
                  {posture.riskDistribution.HIGH +
                    posture.riskDistribution.CRITICAL}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-400">
                  CRIT:{posture.riskDistribution.CRITICAL} HIGH:
                  {posture.riskDistribution.HIGH} ELEV:
                  {posture.riskDistribution.ELEVATED}
                </div>
              </div>

              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Active Threat Campaigns
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-amber-300">
                  {posture.activeThreatCampaignsCount}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-400">
                  Causal multi-module chains
                </div>
              </div>

              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Unresolved Incidents
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-orange-300">
                  {posture.unresolvedIncidentsCount}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-400">
                  PHANTOMNET active incidents
                </div>
              </div>

              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Verified Enforcement
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-emerald-300">
                  {posture.verifiedEnforcementActionsCount}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-400">
                  Pending:{posture.pendingDecisionsCount} Failed:
                  {posture.failedEnforcementActionsCount}
                </div>
              </div>

              <div className="border border-slate-800 bg-[#0B1220] p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Evidence Completeness
                </div>
                <div className="mt-1 text-2xl font-mono font-bold text-cyan-300">
                  {posture.evidenceCompleteness.completenessRatePct !== null
                    ? `${posture.evidenceCompleteness.completenessRatePct}%`
                    : 'N/A'}
                </div>
                <div className="mt-1 text-[11px] font-mono text-slate-400">
                  Live:{posture.evidenceSeparation.liveBackendSignals} Synth:
                  {posture.evidenceSeparation.syntheticDemoSignals}
                </div>
              </div>
            </div>
          )}

          {/* PANEL 2 & PANEL 4: Agent Risk Matrix + Risk Explainability Panel */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* PANEL 2: Agent Risk Matrix */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-7">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <ShieldAlert className="h-4 w-4" />
                  <span>
                    2. Agent Risk Matrix (Deterministic 10-Factor Scoring)
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  {overview.agents.length} Agent(s)
                </span>
              </div>

              {overview.agents.length === 0 ? (
                <div className="border border-slate-800 bg-slate-950/50 p-4 text-xs font-mono text-slate-400">
                  [EMPTY_STORE] No autonomous agents are registered in the
                  authoritative backend store. Register agents or enable
                  explicit demo seeding (`TRUSTFABRIC_SEED_DEMO_DATA=true`) in
                  non-production environments.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                        <th className="py-2 pr-2">Agent</th>
                        <th className="py-2 pr-2">Role / Status</th>
                        <th className="py-2 pr-2">Trust</th>
                        <th className="py-2 pr-2">Risk Score</th>
                        <th className="py-2 pr-2">Top Factor</th>
                        <th className="py-2 pr-2">Policy Action</th>
                        {allowReport && <th className="py-2">Report</th>}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {overview.agents.map((ag) => {
                        const isSelected =
                          ag.agentId === activeAssessment?.agentId;
                        return (
                          <tr
                            key={ag.agentId}
                            onClick={() => {
                              setFocusedAgentId(ag.agentId);
                              onSelectAgent?.(ag.agentId);
                            }}
                            className={`cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-cyan-950/35 text-white'
                                : 'text-slate-300 hover:bg-slate-900/70'
                            }`}
                          >
                            <td className="py-2.5 pr-2">
                              <div className="font-semibold text-white">
                                {ag.agentName}
                              </div>
                              <div className="text-[10px] text-slate-400">
                                {ag.agentId}{' '}
                                {ag.syntheticIncluded ? '[SYNTHETIC]' : '[LIVE]'}
                              </div>
                            </td>
                            <td className="py-2.5 pr-2">
                              <div>{ag.agentRole}</div>
                              <div
                                className={`text-[10px] ${
                                  ag.authoritativeStatus === 'SUSPENDED'
                                    ? 'text-rose-400'
                                    : 'text-emerald-400'
                                }`}
                              >
                                {ag.authoritativeStatus}
                              </div>
                            </td>
                            <td className="py-2.5 pr-2">{ag.trustLevelPct}%</td>
                            <td className="py-2.5 pr-2">
                              <span
                                className={`inline-block border px-2 py-0.5 text-[11px] font-bold ${
                                  CLASSIFICATION_STYLES[ag.riskClassification]
                                }`}
                              >
                                {ag.riskScore}/100 {ag.riskClassification}
                              </span>
                            </td>
                            <td className="py-2.5 pr-2 text-[11px] text-slate-300">
                              {ag.topContributingFactor.replace(/_RISK$/, '')}
                            </td>
                            <td className="py-2.5 pr-2 text-[11px] text-cyan-300">
                              {ag.deterministicPolicyDecision}
                            </td>
                            {allowReport && (
                              <td className="py-2.5">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleExportReport(
                                      'AGENT',
                                      ag.agentId,
                                      'JSON',
                                    );
                                  }}
                                  className="border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-200 hover:border-cyan-400"
                                >
                                  JSON
                                </button>
                              </td>
                            )}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* PANEL 4: Risk Explainability Panel */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <FileSearch className="h-4 w-4" />
                  <span>4. Risk Explainability &amp; 10-Factor Breakdown</span>
                </div>
                <label className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
                  <input
                    type="checkbox"
                    checked={requestAiNarrative}
                    onChange={(e) => setRequestAiNarrative(e.target.checked)}
                    className="accent-cyan-400"
                  />
                  <span>Non-Binding AI Narrative</span>
                </label>
              </div>

              {activeAssessment ? (
                <div className="space-y-3 text-xs font-mono">
                  <div className="flex items-center justify-between border border-slate-800 bg-slate-950/60 p-2.5">
                    <div>
                      <div className="text-sm font-bold text-white">
                        {activeAssessment.agentName} ({activeAssessment.agentId}
                        )
                      </div>
                      <div className="text-[11px] text-slate-400">
                        Formula: {activeAssessment.formulaVersion} | Confidence:{' '}
                        {activeAssessment.confidence}% | Quality:{' '}
                        {activeAssessment.dataQualityStatus}
                      </div>
                    </div>
                    <div
                      className={`border px-2.5 py-1 text-sm font-bold ${
                        CLASSIFICATION_STYLES[
                          activeAssessment.riskClassification
                        ]
                      }`}
                    >
                      {activeAssessment.riskScore}/100 (
                      {activeAssessment.riskClassification})
                    </div>
                  </div>

                  {/* 10 Factors Table */}
                  <div className="max-h-56 overflow-y-auto border border-slate-800/80">
                    <table className="w-full border-collapse text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-slate-800 bg-slate-900/90 text-slate-400">
                          <th className="p-1.5">Factor</th>
                          <th className="p-1.5">Score</th>
                          <th className="p-1.5">Weight</th>
                          <th className="p-1.5">+Contrib</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {activeAssessment.factors.map((f) => (
                          <tr key={f.factorName}>
                            <td className="p-1.5">
                              <div className="text-slate-200">
                                {f.factorLabel}
                              </div>
                              <div className="text-[10px] text-slate-400">
                                {f.explanation}
                              </div>
                            </td>
                            <td className="p-1.5 font-semibold text-white">
                              {f.factorScore}
                            </td>
                            <td className="p-1.5 text-slate-400">
                              {f.factorWeight.toFixed(2)}
                            </td>
                            <td className="p-1.5 font-bold text-cyan-300">
                              +{f.weightedContribution.toFixed(2)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {/* 10 Mandatory Explainability Questions */}
                  {explanation && (
                    <div className="space-y-1.5 border border-slate-800 bg-slate-950/70 p-2.5 text-[11px]">
                      <div className="font-semibold text-cyan-300">
                        Mandatory Explainability Answers (
                        {explanation.explanationId})
                      </div>
                      <div>
                        <span className="text-slate-400">
                          1. What happened:
                        </span>{' '}
                        {explanation.questions.whatHappened}
                      </div>
                      <div>
                        <span className="text-slate-400">2. Actor/Agent:</span>{' '}
                        {explanation.questions.whichAgentOrActorInvolved}
                      </div>
                      <div>
                        <span className="text-slate-400">
                          3. Target Resource:
                        </span>{' '}
                        {explanation.questions.whichResourceTargeted}
                      </div>
                      <div>
                        <span className="text-slate-400">
                          4. Detecting Modules:
                        </span>{' '}
                        {explanation.questions.whichModulesDetectedActivity.join(
                          ', ',
                        )}
                      </div>
                      <div>
                        <span className="text-slate-400">
                          5. Supporting Evidence:
                        </span>{' '}
                        {explanation.questions.whatEvidenceSupportsFinding
                          .slice(0, 5)
                          .join(', ')}
                      </div>
                      <div>
                        <span className="text-slate-400">6. Why Risky:</span>{' '}
                        {explanation.questions.whyConsideredRisky}
                      </div>
                      <div>
                        <span className="text-slate-400">
                          7. Score Calculation:
                        </span>{' '}
                        {explanation.questions.howRiskScoreCalculated}
                      </div>
                      <div>
                        <span className="text-slate-400">8. Confidence:</span>{' '}
                        {explanation.questions.whatIsConfidenceLevel}
                      </div>
                      <div>
                        <span className="text-slate-400">
                          9. Recommended Action:
                        </span>{' '}
                        <span className="text-amber-300">
                          {explanation.questions.whatActionRecommended}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-400">10. Limitations:</span>{' '}
                        {explanation.questions.whatLimitationsRemain.join(
                          ' | ',
                        )}
                      </div>
                      <div className="border-t border-slate-800 pt-1.5 text-[10px] text-slate-400">
                        AI Advisory Status: {explanation.aiAdvisory.status}{' '}
                        (Authority: {explanation.aiAdvisory.nonBindingAuthority}{' '}
                        — Cannot Override Deterministic Policy)
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="text-xs font-mono text-slate-400">
                  Select an agent in the Risk Matrix to inspect its 10-factor
                  explainability record.
                </div>
              )}
            </div>
          </div>

          {/* PANEL 3 & PANEL 5: Threat Campaign Explorer + Enforcement Command Panel */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* PANEL 3: Threat Campaign Explorer */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-6">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <GitBranch className="h-4 w-4" />
                  <span>
                    3. Threat Campaign Explorer &amp; Causal Attack Graph
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  {overview.campaigns.length} Campaign(s)
                </span>
              </div>

              {overview.campaigns.length === 0 ? (
                <div className="border border-slate-800 bg-slate-950/50 p-4 text-xs font-mono text-slate-400">
                  [INSUFFICIENT_CORRELATION_EVIDENCE] No multi-stage causal
                  attack campaigns currently correlated.
                </div>
              ) : (
                <div className="space-y-3 text-xs font-mono">
                  <div className="flex flex-wrap gap-1.5">
                    {overview.campaigns.map((c) => (
                      <button
                        key={c.campaignId}
                        type="button"
                        onClick={() => setFocusedCampaignId(c.campaignId)}
                        className={`border px-2.5 py-1 text-[11px] ${
                          c.campaignId === activeCampaign?.campaignId
                            ? 'border-cyan-400 bg-cyan-950/50 text-white'
                            : 'border-slate-700 bg-slate-900 text-slate-300'
                        }`}
                      >
                        {c.campaignId} [{c.severity}]
                      </button>
                    ))}
                  </div>

                  {activeCampaign && (
                    <div className="space-y-2.5 border border-slate-800 bg-slate-950/60 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-bold text-white">
                            {activeCampaign.title}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            ID: {activeCampaign.campaignId} | Category:{' '}
                            {activeCampaign.category} | Status:{' '}
                            {activeCampaign.status} | Confidence:{' '}
                            {activeCampaign.confidence}%
                          </div>
                        </div>
                        {allowReport && (
                          <div className="flex gap-1.5">
                            <button
                              type="button"
                              onClick={() =>
                                void handleExportReport(
                                  'CAMPAIGN',
                                  activeCampaign.campaignId,
                                  'JSON',
                                )
                              }
                              className="flex items-center gap-1 border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-200 hover:border-cyan-400"
                            >
                              <Download className="h-3 w-3" />
                              <span>JSON</span>
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void handleExportReport(
                                  'CAMPAIGN',
                                  activeCampaign.campaignId,
                                  'HTML',
                                )
                              }
                              className="flex items-center gap-1 border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-200 hover:border-cyan-400"
                            >
                              <Download className="h-3 w-3" />
                              <span>HTML</span>
                            </button>
                          </div>
                        )}
                      </div>

                      <div className="grid grid-cols-2 gap-2 text-[11px]">
                        <div className="border border-slate-800 p-2">
                          <span className="text-slate-400">
                            Involved Agents:
                          </span>{' '}
                          {activeCampaign.involvedAgents.join(', ')}
                        </div>
                        <div className="border border-slate-800 p-2">
                          <span className="text-slate-400">
                            Involved Modules:
                          </span>{' '}
                          {activeCampaign.involvedModules.join(' -> ')}
                        </div>
                      </div>

                      <div className="border border-slate-800 p-2">
                        <div className="mb-1 text-[11px] font-semibold text-cyan-300">
                          Causal Graph ({activeCampaign.graph.nodes.length}{' '}
                          nodes, {activeCampaign.graph.edges.length} edges)
                        </div>
                        <div className="max-h-32 space-y-1 overflow-y-auto text-[11px]">
                          {activeCampaign.causalLinks.map((lnk, idx) => (
                            <div key={idx} className="text-slate-300">
                              [{lnk.linkBasis}] {lnk.fromEventId} &rarr;{' '}
                              {lnk.toEventId}:{' '}
                              <span className="text-slate-400">
                                {lnk.explanation}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>

                      {allowInvestigate && (
                        <div className="flex gap-2">
                          <input
                            type="text"
                            value={campaignInvestigationNote}
                            onChange={(e) =>
                              setCampaignInvestigationNote(e.target.value)
                            }
                            placeholder="Add forensic investigator note..."
                            className="flex-1 border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-white"
                          />
                          <button
                            type="button"
                            onClick={() => void handleInvestigateCampaign()}
                            disabled={loading}
                            className="border border-cyan-500/50 bg-cyan-500/15 px-3 py-1 text-xs text-cyan-200 hover:bg-cyan-500/25"
                          >
                            Record Note
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* PANEL 5: Enforcement Command Panel */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-6">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <Lock className="h-4 w-4" />
                  <span>
                    5. Deterministic Enforcement &amp; Authenticated Dual-Control
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  Policy: {overview.policyConfig.policyId} v
                  {overview.policyConfig.policyVersion}
                </span>
              </div>

              <div className="space-y-3 text-xs font-mono">
                {allowEnforce ? (
                  <>
                    <div className="grid grid-cols-1 gap-2 border border-slate-800 bg-slate-950/60 p-3 md:grid-cols-2">
                      <div>
                        <label className="block text-[10px] uppercase text-slate-400">
                          Target Agent &amp; Policy Floor
                        </label>
                        <div className="mt-1 font-bold text-white">
                          {activeAssessment?.agentId ?? 'None'}
                        </div>
                        <div className="text-[10px] text-amber-300">
                          Minimum Required:{' '}
                          {activeAssessment?.deterministicPolicyDecision ??
                            'N/A'}
                        </div>
                      </div>
                      <div>
                        <label className="block text-[10px] uppercase text-slate-400">
                          Deterministic Action (Downgrade Blocked by Policy)
                        </label>
                        <select
                          value={selectedEnforcementAction}
                          onChange={(e) =>
                            setSelectedEnforcementAction(
                              e.target
                                .value as DeterministicEnforcementActionOut,
                            )
                          }
                          className="mt-1 w-full border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-white"
                        >
                          {ENFORCEMENT_ACTIONS.map((act) => (
                            <option key={act} value={act}>
                              {act}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={enforcementReason}
                        onChange={(e) => setEnforcementReason(e.target.value)}
                        placeholder="Enforcement justification..."
                        className="flex-1 border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      />
                      <button
                        type="button"
                        onClick={() => void handleEvaluateEnforcement()}
                        disabled={loading || !activeAssessment}
                        className="border border-amber-400/50 bg-amber-500/15 px-3 py-1.5 text-xs uppercase text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                      >
                        Evaluate Policy Decision
                      </button>
                    </div>

                    {allowApprove && (
                      <div className="border border-cyan-500/25 bg-slate-950/60 p-2.5 text-[11px] text-slate-300">
                        <div className="font-semibold text-cyan-300">
                          Authenticated Dual-Control Approval Protocol
                        </div>
                        <p className="mt-0.5 text-[10px] text-slate-400">
                          Approver identity is derived strictly from the
                          authenticated session token (never request body). A
                          distinct SECURITY_ADMIN or SUPER_ADMIN session must
                          approve high-impact decisions before execution.
                          Approval state scope:{' '}
                          <span className="text-amber-300">
                            PROCESS_LOCAL_APPROVAL_STATE
                          </span>
                          .
                        </p>
                        <input
                          type="text"
                          value={approvalDecisionNote}
                          onChange={(e) =>
                            setApprovalDecisionNote(e.target.value)
                          }
                          placeholder="Dual-control approval / rejection note..."
                          className="mt-1.5 w-full border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-white"
                        />
                      </div>
                    )}
                  </>
                ) : (
                  <div className="border border-slate-800 bg-slate-950/60 p-3 text-[11px] text-slate-400">
                    Enforcement mutation and dual-control approval controls
                    require SECURITY_ADMIN or SUPER_ADMIN privileges. Viewing
                    historical decisions in read-only mode.
                  </div>
                )}

                {/* Decisions & Closed-Loop Verification List */}
                <div className="max-h-72 space-y-2 overflow-y-auto">
                  {overview.recentDecisions.length === 0 ? (
                    <div className="border border-slate-800 bg-slate-950/50 p-3 text-[11px] text-slate-400">
                      No enforcement decisions recorded yet.
                    </div>
                  ) : (
                    overview.recentDecisions.map((dec) => {
                      const needsApproval =
                        dec.authorizationResult.dualApprovalRequired &&
                        dec.approvalReferences.status ===
                          'PENDING_DUAL_APPROVAL';
                      const canExecuteNow =
                        !dec.executionResult.executed &&
                        (dec.approvalReferences.status === 'NOT_REQUIRED' ||
                          dec.approvalReferences.status === 'APPROVED');

                      return (
                        <div
                          key={dec.decisionId}
                          className="border border-slate-800 bg-slate-950/70 p-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <span className="font-bold text-white">
                                {dec.decisionId}
                              </span>{' '}
                              &rarr;{' '}
                              <span className="text-cyan-300">
                                {dec.selectedAction}
                              </span>{' '}
                              on{' '}
                              <span className="text-slate-200">
                                {dec.agentId}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px]">
                                Approval: {dec.approvalReferences.status}
                              </span>
                              <span className="border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px]">
                                Exec: {dec.executionResult.status}
                              </span>
                              <span
                                className={`border px-2 py-0.5 text-[10px] ${
                                  dec.verificationResult?.status ===
                                  'ENFORCEMENT_VERIFIED'
                                    ? 'border-emerald-500/40 bg-emerald-950/50 text-emerald-300'
                                    : 'border-amber-500/40 bg-amber-950/50 text-amber-300'
                                }`}
                              >
                                Verify:{' '}
                                {dec.verificationResult?.status ??
                                  'NOT_VERIFIED'}
                              </span>
                            </div>
                          </div>

                          <div className="mt-1 text-[11px] text-slate-400">
                            {dec.decisionReason}
                          </div>

                          <div className="mt-1 text-[10px] text-slate-500">
                            Requester: {dec.approvalReferences.requestedByActor}{' '}
                            {dec.approvalReferences.approvedByActor
                              ? `| Approver: ${dec.approvalReferences.approvedByActor} (${dec.approvalReferences.approvedByRole ?? 'ADMIN'})`
                              : ''}
                            {dec.approvalReferences.expiresAt
                              ? ` | Expires: ${dec.approvalReferences.expiresAt}`
                              : ''}
                          </div>

                          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400">
                            <div>
                              Audit:{' '}
                              {dec.evidenceReferences.auditRecordId ??
                                'PENDING'}{' '}
                              | ORACLE:{' '}
                              {dec.evidenceReferences.oracleEvidenceId ??
                                'PENDING'}{' '}
                              | Scope:{' '}
                              {dec.evidenceReferences
                                .evidencePersistenceScope ??
                                'PROCESS_LOCAL_RAM'}
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {allowApprove && needsApproval && (
                                <>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleApproveDecision(dec)
                                    }
                                    disabled={loading}
                                    className="flex items-center gap-1 border border-emerald-500/50 bg-emerald-500/15 px-2 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-500/25"
                                  >
                                    <CheckCircle2 className="h-3 w-3" />
                                    <span>Approve Decision</span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleRejectDecision(dec)
                                    }
                                    disabled={loading}
                                    className="flex items-center gap-1 border border-rose-500/50 bg-rose-500/15 px-2 py-0.5 text-[10px] text-rose-200 hover:bg-rose-500/25"
                                  >
                                    <XCircle className="h-3 w-3" />
                                    <span>Reject</span>
                                  </button>
                                </>
                              )}
                              {allowEnforce && canExecuteNow && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleExecuteDecision(dec)
                                  }
                                  disabled={loading}
                                  className="border border-emerald-500/50 bg-emerald-500/15 px-2 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-500/25"
                                >
                                  Execute Action
                                </button>
                              )}
                              {allowEnforce && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleReverifyDecision(dec.decisionId)
                                  }
                                  disabled={loading}
                                  className="border border-cyan-500/50 bg-cyan-500/15 px-2 py-0.5 text-[10px] text-cyan-200 hover:bg-cyan-500/25"
                                >
                                  Verify Authoritative State
                                </button>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* PANEL 6 & PANEL 7: Security Posture Matrix + Live Intelligence Feed */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* PANEL 6: Security Posture Matrix */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-6">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>6. Platform Security Posture Matrix (10 Domains)</span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  No False-Green Default
                </span>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {(posture?.domains ?? []).map((dom) => (
                  <div
                    key={dom.domainId}
                    className="border border-slate-800 bg-slate-950/60 p-2.5 text-xs font-mono"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">
                        {dom.domainName}
                      </span>
                      <span
                        className={`border px-1.5 py-0.5 text-[10px] ${
                          dom.status === 'HEALTHY'
                            ? 'border-emerald-500/40 text-emerald-300'
                            : dom.status === 'GUARDED'
                            ? 'border-cyan-500/40 text-cyan-300'
                            : dom.status === 'UNKNOWN' ||
                              dom.status === 'UNAVAILABLE'
                            ? 'border-slate-600 text-slate-400'
                            : 'border-rose-500/40 text-rose-300'
                        }`}
                      >
                        {dom.status}{' '}
                        {dom.score !== null ? `(${dom.score})` : ''}
                      </span>
                    </div>
                    <div className="mt-1 text-[10px] text-slate-400">
                      Live:{dom.liveEventCount} | Synth:{dom.syntheticEventCount}{' '}
                      | Verified:{dom.verifiedCount}
                    </div>
                    <div className="mt-1 text-[10px] text-slate-300">
                      {dom.findings[0]}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* PANEL 7: Live Intelligence Feed */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-6">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <Activity className="h-4 w-4" />
                  <span>7. Normalized Multi-Module Security Signal Feed</span>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  {overview.recentSignals.length} Recent Signal(s)
                </span>
              </div>

              {overview.recentSignals.length === 0 ? (
                <div className="border border-slate-800 bg-slate-950/50 p-4 text-xs font-mono text-slate-400">
                  No normalized multi-module signals recorded in the active
                  scope.
                </div>
              ) : (
                <div className="max-h-72 space-y-1.5 overflow-y-auto text-xs font-mono">
                  {overview.recentSignals.map((sig) => (
                    <div
                      key={sig.eventId}
                      className="border border-slate-800/80 bg-slate-950/60 p-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1 text-[10px]">
                        <span className="font-bold text-cyan-300">
                          [{sig.sourceModule}] {sig.eventId}
                        </span>
                        <span className="text-slate-400">
                          {sig.provenance} | {sig.verificationStatus}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-200">
                        {sig.summary}
                      </div>
                      <div className="mt-0.5 text-[10px] text-slate-400">
                        Agent: {sig.agentId ?? 'N/A'} | Decision:{' '}
                        {sig.policyDecision} | Outcome: {sig.executionOutcome} |
                        Severity: {sig.severity}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* PANEL 8 & PANEL 9: Module Health & Limitations Matrix + Investigation Report Export */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* PANEL 8: Module Health & Platform Limitations */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-7">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <Server className="h-4 w-4" />
                  <span>
                    8. Module Health &amp; Honest Platform Limitations
                  </span>
                </div>
                <span className="text-[11px] font-mono text-amber-300">
                  {posture?.persistenceStatus ?? 'PROCESS_LOCAL_RAM'}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {(posture?.moduleHealth ?? []).map((mod) => (
                  <div
                    key={mod.moduleId}
                    className="border border-slate-800 bg-slate-950/60 p-2 text-[11px] font-mono"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        {mod.moduleName}
                      </span>
                      <span
                        className={`border px-1.5 py-0.5 text-[10px] ${
                          mod.status === 'OPERATIONAL'
                            ? 'border-emerald-500/40 text-emerald-300'
                            : mod.status === 'INTEGRITY_ALERT'
                            ? 'border-rose-500/50 text-rose-300'
                            : 'border-amber-500/40 text-amber-300'
                        }`}
                      >
                        {mod.status}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[10px] text-slate-400">
                      Stage {mod.stage} | Live:{mod.liveRecordCount} | Synth:
                      {mod.syntheticRecordCount}
                    </div>
                    <div className="mt-0.5 text-[10px] text-slate-300">
                      {mod.detail}
                    </div>
                  </div>
                ))}
              </div>

              {(posture?.knownPlatformLimitations ?? []).length > 0 && (
                <div className="mt-3 border border-amber-500/30 bg-amber-950/20 p-2.5 text-[11px] font-mono">
                  <div className="mb-1 flex items-center gap-1.5 font-semibold text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    <span>Disclosed Platform &amp; Persistence Limitations</span>
                  </div>
                  <ul className="list-disc space-y-1 pl-4 text-[10px] text-slate-300">
                    {(posture?.knownPlatformLimitations ?? []).map(
                      (lim, idx) => (
                        <li key={idx}>{lim}</li>
                      ),
                    )}
                  </ul>
                </div>
              )}
            </div>

            {/* PANEL 9: Investigation Report Export Panel */}
            <div className="border border-slate-800 bg-[#0A101D] p-4 lg:col-span-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                  <Terminal className="h-4 w-4" />
                  <span>9. Forensic Investigation Report Export</span>
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  14-Section JSON / HTML
                </span>
              </div>

              {allowReport ? (
                <div className="space-y-3 text-xs font-mono">
                  <div className="border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] text-slate-400">
                      Selected Agent Report Target:{' '}
                      <span className="font-bold text-white">
                        {activeAssessment?.agentId ?? 'None Selected'}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={loading || !activeAssessment}
                        onClick={() =>
                          activeAssessment &&
                          void handleExportReport(
                            'AGENT',
                            activeAssessment.agentId,
                            'JSON',
                          )
                        }
                        className="flex items-center gap-1.5 border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Export Agent JSON</span>
                      </button>
                      <button
                        type="button"
                        disabled={loading || !activeAssessment}
                        onClick={() =>
                          activeAssessment &&
                          void handleExportReport(
                            'AGENT',
                            activeAssessment.agentId,
                            'HTML',
                          )
                        }
                        className="flex items-center gap-1.5 border border-slate-700 bg-slate-900 px-3 py-1.5 text-[11px] text-slate-200 hover:border-cyan-400 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Export Agent HTML</span>
                      </button>
                    </div>
                  </div>

                  <div className="border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] text-slate-400">
                      Selected Campaign Report Target:{' '}
                      <span className="font-bold text-white">
                        {activeCampaign?.campaignId ?? 'None Correlated'}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={loading || !activeCampaign}
                        onClick={() =>
                          activeCampaign &&
                          void handleExportReport(
                            'CAMPAIGN',
                            activeCampaign.campaignId,
                            'JSON',
                          )
                        }
                        className="flex items-center gap-1.5 border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Export Campaign JSON</span>
                      </button>
                      <button
                        type="button"
                        disabled={loading || !activeCampaign}
                        onClick={() =>
                          activeCampaign &&
                          void handleExportReport(
                            'CAMPAIGN',
                            activeCampaign.campaignId,
                            'HTML',
                          )
                        }
                        className="flex items-center gap-1.5 border border-slate-700 bg-slate-900 px-3 py-1.5 text-[11px] text-slate-200 hover:border-cyan-400 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Export Campaign HTML</span>
                      </button>
                    </div>
                  </div>

                  {exportedReportPreview && (
                    <div className="border border-cyan-500/30 bg-slate-950 p-2.5">
                      <div className="mb-1 flex items-center justify-between text-[11px] text-cyan-300">
                        <span>Generated Investigation Report Preview</span>
                        <button
                          type="button"
                          onClick={() => setExportedReportPreview(null)}
                          className="text-slate-400 hover:text-white"
                        >
                          Close
                        </button>
                      </div>
                      <pre className="max-h-44 overflow-auto text-[10px] text-slate-300">
                        {exportedReportPreview.slice(0, 3000)}
                      </pre>
                    </div>
                  )}
                </div>
              ) : (
                <div className="border border-slate-800 bg-slate-950/60 p-3 text-[11px] font-mono text-slate-400">
                  Report export requires `ai-risk:report` permission.
                </div>
              )}
            </div>
          </div>

          {/* PANEL 10: Live 10-Gate Task Security Decision Chain (Phase D) */}
          <div className="border border-slate-800 bg-[#0A101D] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
                <GitBranch className="h-4 w-4" />
                <span>10. Live Task Security Decision Chain (10 Chronological Security Gates)</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                Stream: {wsStatus === 'CONNECTED' ? 'WS LIVE' : wsStatus}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <select
                aria-label="Select runtime task for decision chain"
                value={selectedChainTaskId}
                onChange={(e) => setSelectedChainTaskId(e.target.value)}
                className="min-w-[240px] flex-1 border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              >
                <option value="">
                  {runtimeTasks.length > 0
                    ? 'Select a live runtime task...'
                    : 'No runtime tasks yet (enter Task ID below)'}
                </option>
                {runtimeTasks.map((t) => (
                  <option key={t.taskId} value={t.taskId}>
                    {t.taskId} · {t.agentId} ({t.status})
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={selectedChainTaskId}
                onChange={(e) => setSelectedChainTaskId(e.target.value)}
                placeholder="Or paste Task ID (e.g. TSK-...)"
                className="w-56 border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
              <button
                type="button"
                disabled={chainLoading || !selectedChainTaskId.trim() || !adminToken}
                onClick={() => {
                  const tid = selectedChainTaskId.trim();
                  if (!tid || !adminToken) return;
                  setChainLoading(true);
                  setChainError(null);
                  void SecurityGatewayApi.getTaskSecurityDecisionChain(
                    apiBaseUrl,
                    tid,
                    adminToken,
                  )
                    .then((res) => setTaskDecisionChain(res))
                    .catch((err: unknown) =>
                      setChainError(
                        err instanceof Error
                          ? err.message
                          : 'Failed to inspect task decision chain.',
                      ),
                    )
                    .finally(() => setChainLoading(false));
                }}
                className="border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
              >
                {chainLoading ? 'Tracing...' : 'Inspect Decision Chain'}
              </button>
            </div>

            {chainError && (
              <div className="border border-rose-500/40 bg-rose-950/40 p-2 text-xs font-mono text-rose-200">
                {chainError}
              </div>
            )}

            {taskDecisionChain && (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 border border-slate-800 bg-slate-950/75 p-2.5 text-xs font-mono tabular-nums">
                  <div className="text-slate-200">
                    Task <span className="text-cyan-300">{taskDecisionChain.taskId}</span> ·{' '}
                    {taskDecisionChain.agentId} · {taskDecisionChain.taskStatus} · Subtasks:{' '}
                    {taskDecisionChain.subtaskCount} · ORACLE:{' '}
                    {taskDecisionChain.linkedOracleEvidenceCount}
                  </div>
                  <span
                    className={`border px-2 py-0.5 text-[11px] ${
                      taskDecisionChain.overallVerdict === 'VERIFIED_SECURE'
                        ? 'border-emerald-500/40 text-emerald-300'
                        : taskDecisionChain.overallVerdict === 'BLOCKED_OR_CONTAINED'
                        ? 'border-rose-500/40 text-rose-300'
                        : 'border-amber-500/40 text-amber-300'
                    }`}
                  >
                    {taskDecisionChain.overallVerdict}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-5">
                  {taskDecisionChain.gates.map((gate) => (
                    <div
                      key={gate.gateId}
                      className={`border p-2.5 text-[11px] font-mono space-y-1 ${
                        gate.status === 'PASSED'
                          ? 'border-emerald-500/35 bg-emerald-950/20'
                          : gate.status === 'BLOCKED'
                          ? 'border-rose-500/45 bg-rose-950/25'
                          : gate.status === 'PENDING_APPROVAL' ||
                            gate.status === 'FLAGGED' ||
                            gate.status === 'DEGRADED'
                          ? 'border-amber-500/40 bg-amber-950/20'
                          : 'border-slate-800 bg-slate-950/70'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 text-[10px]">
                        <span className="text-cyan-300 font-semibold">
                          0{gate.gateOrder}. {gate.moduleLabel}
                        </span>
                        <span className="text-slate-200">{gate.status}</span>
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">
                        {gate.stageLabel} · {gate.decision}
                      </div>
                      <div className="text-[11px] text-slate-200 line-clamp-2">
                        {gate.summary}
                      </div>
                      {gate.evidenceIds.length > 0 && (
                        <div className="text-[10px] text-slate-500 truncate">
                          Evidence: {gate.evidenceIds.join(', ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </>
      )}
      </div>
    </div>
  );
};
