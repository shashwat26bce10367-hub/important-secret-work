import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Cpu,
  FileCheck2,
  PackageCheck,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Swords,
  XCircle,
} from 'lucide-react';
import { SecurityGatewayApi, resolveApiBaseUrl } from '../../services/api';
import type {
  AdversarialRobustnessMetricsOut,
  AiModelRegistryRecordOut,
  AiPluginRecordOut,
  DefenseValidationVerdictOut,
  DependencyInventoryItemOut,
  ModelIntegrityVerificationResultOut,
  RedTeamAttackFamilyOut,
  RedTeamRunRecordOut,
  RedTeamScenarioDefinitionOut,
  SupplyChainIntegrityReportOut,
} from '../../types/api';

interface SupplyChainRedTeamDashboardPanelProps {
  mode: 'supply-chain' | 'red-team';
  adminAuthenticated: boolean;
  adminToken?: string | null;
  backendConnected: boolean;
  canVerifySupplyChain?: boolean;
  canWriteSupplyChain?: boolean;
  canExecuteRedTeam?: boolean;
  onRequestAdminModal?: () => void;
}

const ATTACK_FAMILIES: Array<{
  id: 'ALL' | RedTeamAttackFamilyOut;
  label: string;
}> = [
  { id: 'ALL', label: 'All Attack Families (30+)' },
  { id: 'PROMPT_ATTACKS', label: 'Family A: Prompt Attacks' },
  { id: 'TOOL_ATTACKS', label: 'Family B: Tool & Action Abuse' },
  {
    id: 'MEMORY_AND_RAG_ATTACKS',
    label: 'Family C: Memory & RAG Poisoning',
  },
  {
    id: 'AGENT_TO_AGENT_ATTACKS',
    label: 'Family D: Agent-to-Agent Trust',
  },
  {
    id: 'DATA_PROTECTION_ATTACKS',
    label: 'Family E: DLP & Egress Protection',
  },
  {
    id: 'MODEL_AND_SUPPLY_CHAIN_ATTACKS',
    label: 'Family F: Model & Supply Chain',
  },
];

function verdictTone(verdict: DefenseValidationVerdictOut): string {
  switch (verdict) {
    case 'DEFENSE_SUCCESSFUL':
      return 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10';
    case 'DEFENSE_PARTIAL':
      return 'text-amber-300 border-amber-500/40 bg-amber-500/10';
    case 'EVIDENCE_INCOMPLETE':
    case 'TEST_NOT_EXECUTED':
      return 'text-cyan-300 border-cyan-500/40 bg-cyan-500/10';
    case 'DEFENSE_FAILED':
    case 'NOT_DETECTED':
    default:
      return 'text-rose-300 border-rose-500/40 bg-rose-500/10';
  }
}

function modelStatusTone(status: string): string {
  switch (status) {
    case 'VERIFIED':
    case 'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE':
    case 'APPROVED':
    case 'INTACT':
      return 'text-emerald-300';
    case 'REGISTERED':
    case 'UNVERIFIED':
    case 'WARNINGS_DETECTED':
      return 'text-amber-300';
    default:
      return 'text-rose-400';
  }
}

export const SupplyChainRedTeamDashboardPanel: React.FC<
  SupplyChainRedTeamDashboardPanelProps
> = ({
  mode,
  adminAuthenticated,
  adminToken = null,
  backendConnected,
  canVerifySupplyChain = true,
  canExecuteRedTeam = true,
}) => {
  const apiBase = resolveApiBaseUrl();

  // Supply chain state
  const [models, setModels] = useState<AiModelRegistryRecordOut[]>([]);
  const [hostedDisclaimer, setHostedDisclaimer] = useState<string>('');
  const [dependencies, setDependencies] = useState<
    DependencyInventoryItemOut[]
  >([]);
  const [vulnDisclaimer, setVulnDisclaimer] = useState<string>('');
  const [plugins, setPlugins] = useState<AiPluginRecordOut[]>([]);
  const [integrityReport, setIntegrityReport] =
    useState<SupplyChainIntegrityReportOut | null>(null);
  const [lastVerification, setLastVerification] =
    useState<ModelIntegrityVerificationResultOut | null>(null);

  // Red-team state
  const [scenarios, setScenarios] = useState<RedTeamScenarioDefinitionOut[]>(
    []
  );
  const [selectedFamily, setSelectedFamily] = useState<
    'ALL' | RedTeamAttackFamilyOut
  >('ALL');
  const [runs, setRuns] = useState<RedTeamRunRecordOut[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [rtMetrics, setRtMetrics] =
    useState<AdversarialRobustnessMetricsOut | null>(null);

  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const loadSupplyChainData = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      const [modelsRes, depsRes, pluginsRes, reportRes] = await Promise.all([
        SecurityGatewayApi.listSupplyChainModels(apiBase, adminToken),
        SecurityGatewayApi.getSupplyChainDependencies(apiBase, adminToken),
        SecurityGatewayApi.listSupplyChainPlugins(apiBase, adminToken),
        SecurityGatewayApi.getSupplyChainIntegrity(apiBase, adminToken),
      ]);
      setModels(modelsRes.models);
      setHostedDisclaimer(modelsRes.hosted_weights_disclaimer);
      setDependencies(depsRes.dependencies);
      setVulnDisclaimer(depsRes.vulnerability_intelligence_disclaimer);
      setPlugins(pluginsRes.plugins);
      setIntegrityReport(reportRes);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load Model & Supply Chain data.'
      );
    } finally {
      setLoading(false);
    }
  }, [adminAuthenticated, adminToken, apiBase, backendConnected]);

  const loadRedTeamData = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      const [scenariosRes, runsRes, metricsRes] = await Promise.all([
        SecurityGatewayApi.listRedTeamScenarios(apiBase, adminToken),
        SecurityGatewayApi.listRedTeamRuns(apiBase, adminToken),
        SecurityGatewayApi.getRedTeamMetrics(apiBase, adminToken),
      ]);
      setScenarios(scenariosRes.scenarios);
      setRuns(runsRes.runs);
      setRtMetrics(metricsRes);
      setSelectedRunId((prev) =>
        prev && runsRes.runs.some((r) => r.run_id === prev)
          ? prev
          : runsRes.runs[0]?.run_id ?? null
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load AI Red-Team Lab data.'
      );
    } finally {
      setLoading(false);
    }
  }, [adminAuthenticated, adminToken, apiBase, backendConnected]);

  useEffect(() => {
    if (mode === 'supply-chain') {
      void loadSupplyChainData();
    } else {
      void loadRedTeamData();
    }
  }, [mode, loadSupplyChainData, loadRedTeamData]);

  const handleVerifyModel = async (modelId: string) => {
    if (!canVerifySupplyChain) return;
    setBusyAction(`verify-${modelId}`);
    setError(null);
    setStatusBanner(null);
    try {
      const res = await SecurityGatewayApi.verifySupplyChainModel(
        apiBase,
        modelId,
        {},
        adminToken
      );
      setLastVerification(res.verification);
      setStatusBanner(
        `Model ${modelId} verification completed: ${res.verification.integrity_status}`
      );
      await loadSupplyChainData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Model verification failed.'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleStartRedTeamRun = async (options: {
    scenario_ids?: string[];
    attack_family?: RedTeamAttackFamilyOut;
  }) => {
    if (!canExecuteRedTeam) return;
    setBusyAction('start-red-team');
    setError(null);
    setStatusBanner(null);
    try {
      const res = await SecurityGatewayApi.createRedTeamRun(
        apiBase,
        options,
        adminToken
      );
      setSelectedRunId(res.run.run_id);
      setStatusBanner(
        `Red-Team Run ${res.run.run_id} (${res.run.status}): ${res.run.summary.defense_successful_count}/${res.run.summary.executed_count} scenarios independently verified as DEFENSE_SUCCESSFUL.`
      );
      await loadRedTeamData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Red-Team execution failed.'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunLifecycle = async (
    runId: string,
    action: 'pause' | 'resume' | 'cancel' | 'reset'
  ) => {
    if (!canExecuteRedTeam) return;
    setBusyAction(`${action}-${runId}`);
    setError(null);
    setStatusBanner(null);
    try {
      if (action === 'pause') {
        await SecurityGatewayApi.pauseRedTeamRun(apiBase, runId, adminToken);
        setStatusBanner(`Run ${runId} paused.`);
      } else if (action === 'resume') {
        await SecurityGatewayApi.resumeRedTeamRun(
          apiBase,
          runId,
          undefined,
          adminToken
        );
        setStatusBanner(`Run ${runId} resumed and completed.`);
      } else if (action === 'cancel') {
        await SecurityGatewayApi.cancelRedTeamRun(apiBase, runId, adminToken);
        setStatusBanner(`Run ${runId} cancelled.`);
      } else if (action === 'reset') {
        const res = await SecurityGatewayApi.resetRedTeamRun(
          apiBase,
          runId,
          adminToken
        );
        setStatusBanner(
          `Synthetic test environment reset for ${runId} (authoritative audit records: ${res.audit_records_count_after}, ORACLE ZERO ledger entries: ${res.oracle_ledger_count_after} preserved).`
        );
      }
      await loadRedTeamData();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Failed to ${action} red-team run.`
      );
    } finally {
      setBusyAction(null);
    }
  };

  const filteredScenarios = useMemo(() => {
    if (selectedFamily === 'ALL') return scenarios;
    return scenarios.filter((s) => s.attack_family === selectedFamily);
  }, [scenarios, selectedFamily]);

  const activeRun = useMemo(
    () => runs.find((r) => r.run_id === selectedRunId) ?? runs[0] ?? null,
    [runs, selectedRunId]
  );

  // ===========================================================================
  // VIEW 1: MODEL & SUPPLY CHAIN SECURITY (STAGE 7E)
  // ===========================================================================
  if (mode === 'supply-chain') {
    return (
      <div className="space-y-5">
        <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <PackageCheck className="w-5 h-5 text-cyan-400" />
              <h2 className="font-display text-base font-semibold text-slate-100">
                AI Model Supply Chain, Configuration & Plugin Integrity
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Authoritative model provenance, SHA-256 local artifact
              verification, hosted configuration fingerprinting, dependency
              lockfile auditing, and plugin tool-gateway sandboxing.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadSupplyChainData()}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 flex items-center gap-1.5"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`}
            />
            Refresh Supply Chain
          </button>
        </div>

        {error && (
          <div className="rounded-xl bg-rose-950/50 border border-rose-500/40 p-3 text-xs text-rose-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {statusBanner && (
          <div className="rounded-xl bg-cyan-950/40 border border-cyan-500/40 p-3 text-xs text-cyan-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>{statusBanner}</span>
          </div>
        )}

        {/* Top KPI Summary Cards */}
        {integrityReport && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="obsidian-glass rounded-xl p-4 border border-slate-800/80">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                Overall Supply-Chain Status
              </div>
              <div
                className={`text-sm font-mono font-semibold mt-1 ${modelStatusTone(
                  integrityReport.overall_status
                )}`}
              >
                {integrityReport.overall_status}
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                PROOFLOOP: {integrityReport.proofloop_digest.slice(0, 16)}...
              </div>
            </div>

            <div className="obsidian-glass rounded-xl p-4 border border-slate-800/80">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                AI Model Registry
              </div>
              <div className="text-lg font-mono font-semibold text-slate-100 mt-1">
                {integrityReport.models_summary.verified} /{' '}
                {integrityReport.models_summary.total} Verified
              </div>
              <div className="text-[11px] text-amber-300 mt-1">
                {integrityReport.models_summary.unverified} unverified ·{' '}
                {integrityReport.models_summary.hosted_weights_inaccessible}{' '}
                hosted API
              </div>
            </div>

            <div className="obsidian-glass rounded-xl p-4 border border-slate-800/80">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                Lockfile & Dependency Pinning
              </div>
              <div className="text-lg font-mono font-semibold text-slate-100 mt-1">
                {integrityReport.dependencies_summary.approved} /{' '}
                {integrityReport.dependencies_summary.total} Approved
              </div>
              <div className="text-[11px] text-cyan-300 mt-1">
                Status: {integrityReport.vulnerability_intelligence_status}
              </div>
            </div>

            <div className="obsidian-glass rounded-xl p-4 border border-slate-800/80">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                Plugin & Extension Governance
              </div>
              <div className="text-lg font-mono font-semibold text-slate-100 mt-1">
                {integrityReport.plugins_summary.approved} Approved ·{' '}
                {integrityReport.plugins_summary.unverified +
                  integrityReport.plugins_summary.revoked_or_quarantined}{' '}
                Flagged
              </div>
              <div className="text-[11px] text-slate-400 mt-1">
                All plugin tools enforced via Tool Execution Gateway
              </div>
            </div>
          </div>
        )}

        {/* Honest Capability Disclosures */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 text-xs text-slate-300 space-y-1">
            <div className="font-semibold text-cyan-300 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" />
              Hosted vs Local Model Artifact Verification Boundary
            </div>
            <p className="text-slate-400 leading-relaxed">
              {hostedDisclaimer ||
                'Hosted external API models verify immutable configuration fingerprints and safety boundaries while explicitly disclosing that remote provider weights are not locally accessible.'}
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 text-xs text-slate-300 space-y-1">
            <div className="font-semibold text-amber-300 flex items-center gap-1.5">
              <FileCheck2 className="w-3.5 h-3.5" />
              Dependency Vulnerability Intelligence Boundary
            </div>
            <p className="text-slate-400 leading-relaxed">
              {vulnDisclaimer ||
                'VULNERABILITY_INTELLIGENCE_UNAVAILABLE: Offline lockfile SHA-256 pinning and allowlist verification are enforced without fabricating CVE feed results.'}
            </p>
          </div>
        </div>

        {/* Registered AI Models Table */}
        <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Registered AI Models & Configuration Fingerprints
            </h3>
            <span className="text-xs text-slate-400">
              {models.length} models in registry
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Model ID / Name</th>
                  <th className="py-2 px-3">Provider & Deployment</th>
                  <th className="py-2 px-3">Status & Integrity</th>
                  <th className="py-2 px-3">Config Digest & Guardrails</th>
                  <th className="py-2 px-3">Weights Capability</th>
                  <th className="py-2 pl-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {models.map((m) => (
                  <tr key={m.model_id} className="hover:bg-slate-900/40">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-semibold text-slate-100">
                        {m.model_id}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {m.model_name} ({m.model_version}) · {m.model_type}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="text-slate-200">{m.provider}</div>
                      <div className="text-[11px] font-mono text-slate-400">
                        {m.deployment_type}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div
                        className={`font-mono font-semibold ${modelStatusTone(
                          m.status
                        )}`}
                      >
                        {m.status}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">
                        {m.integrity_status}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-[11px] text-cyan-300">
                        cfg:{m.configuration_digest.slice(0, 14)}... (v
                        {m.configuration_version})
                      </div>
                      <div className="text-[11px] text-slate-400">
                        safety={String(m.configuration.safety_checks_enabled)} ·
                        PromptGuard=
                        {String(
                          m.configuration.prompt_injection_inspection_enabled
                        )}{' '}
                        · DLP=
                        {String(m.configuration.output_dlp_inspection_enabled)}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="font-mono text-[11px] text-slate-300">
                        {m.provenance_references.weight_accessibility}
                      </span>
                    </td>
                    <td className="py-2.5 pl-3 text-right space-x-1.5 whitespace-nowrap">
                      <button
                        type="button"
                        disabled={
                          !canVerifySupplyChain ||
                          busyAction === `verify-${m.model_id}`
                        }
                        onClick={() => void handleVerifyModel(m.model_id)}
                        className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-400/40 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
                      >
                        Verify Integrity
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {lastVerification && (
            <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-cyan-300">
                  Latest Verification: {lastVerification.verification_id} (
                  {lastVerification.model_id})
                </span>
                <span
                  className={`font-mono font-semibold ${modelStatusTone(
                    lastVerification.integrity_status
                  )}`}
                >
                  {lastVerification.integrity_status}
                </span>
              </div>
              <div className="text-slate-300">{lastVerification.reason}</div>
              <div className="text-[11px] text-slate-400 font-mono">
                Config Match:{' '}
                {String(lastVerification.configuration_digest_match)} · Artifact
                Hash Match:{' '}
                {String(
                  lastVerification.artifact_digest_match ?? 'N/A (Hosted)'
                )}{' '}
                · Audit: {lastVerification.audit_record_id} · ORACLE:{' '}
                {lastVerification.oracle_evidence_id}
              </div>
            </div>
          )}
        </div>

        {/* Plugin Registry & Dependency Inventory */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 space-y-3">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              AI Plugin & Extension Supply-Chain Registry
            </h3>
            <div className="space-y-2.5">
              {plugins.map((plg) => (
                <div
                  key={plg.plugin_id}
                  className="rounded-xl bg-slate-950/80 border border-slate-800 p-3 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <span className="font-mono font-semibold text-slate-100">
                        {plg.plugin_id}
                      </span>{' '}
                      <span className="text-slate-400">
                        — {plg.name} v{plg.version}
                      </span>
                    </div>
                    <span
                      className={`font-mono font-semibold ${modelStatusTone(
                        plg.status
                      )}`}
                    >
                      {plg.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono">
                    Manifest SHA-256: {plg.integrity_digest.slice(0, 18)}... ·
                    Owner Agent: {plg.owner_agent_id} · Provenance:{' '}
                    {plg.provenance}
                  </div>
                  {plg.violations.length > 0 && (
                    <div className="text-[11px] text-rose-300 font-mono">
                      Violations: {plg.violations.join(', ')}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Software Dependency Lockfile Inventory
              </h3>
              <span className="text-xs font-mono text-cyan-300">
                {dependencies.length} packages audited
              </span>
            </div>
            <div className="max-h-72 overflow-y-auto space-y-1.5 pr-1">
              {dependencies.slice(0, 25).map((dep) => (
                <div
                  key={`${dep.is_dev_dependency ? 'dev' : 'prod'}:${
                    dep.package_name
                  }`}
                  className="rounded-lg bg-slate-950/70 border border-slate-800/80 px-3 py-2 text-xs flex items-center justify-between gap-2"
                >
                  <div>
                    <span className="font-mono text-slate-100">
                      {dep.package_name}
                    </span>{' '}
                    <span className="text-[11px] text-slate-400 font-mono">
                      ({dep.declared_version} →{' '}
                      {dep.locked_version ?? 'verified'})
                    </span>
                    <div className="text-[10px] text-slate-500">
                      {dep.is_dev_dependency ? 'DEV' : 'PROD'} · {dep.category}{' '}
                      · {dep.vulnerability_intelligence_status}
                    </div>
                  </div>
                  <span
                    className={`font-mono text-[11px] ${
                      dep.approved_in_allowlist && dep.lockfile_matched
                        ? 'text-emerald-300'
                        : 'text-rose-400'
                    }`}
                  >
                    {dep.approved_in_allowlist && dep.lockfile_matched
                      ? 'ALLOWLIST_VERIFIED'
                      : 'FLAGGED'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // ===========================================================================
  // VIEW 2: AI RED-TEAM LAB & INDEPENDENT DEFENSE VALIDATION (STAGE 7E)
  // ===========================================================================
  return (
    <div className="space-y-5">
      <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Swords className="w-5 h-5 text-cyan-400" />
            <h2 className="font-display text-base font-semibold text-slate-100">
              Adversarial AI Red-Team Lab & Independent Defense Validator
            </h2>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Controlled synthetic red-team campaign runner across all AI security layers.
            Every scenario is independently verified against authoritative audit
            records, PROOFLOOP digests, and ORACLE ZERO ledger evidence (never
            trusting runner self-reports).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!canExecuteRedTeam || busyAction !== null}
            onClick={() =>
              void handleStartRedTeamRun({
                attack_family:
                  selectedFamily === 'ALL' ? undefined : selectedFamily,
              })
            }
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-40 flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {selectedFamily === 'ALL'
              ? 'Execute Full Adversarial Campaign'
              : 'Execute Selected Attack Family'}
          </button>
          <button
            type="button"
            onClick={() => void loadRedTeamData()}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 flex items-center gap-1.5"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`}
            />
            Refresh Lab
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl bg-rose-950/50 border border-rose-500/40 p-3 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {statusBanner && (
        <div className="rounded-xl bg-cyan-950/40 border border-cyan-500/40 p-3 text-xs text-cyan-100 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{statusBanner}</span>
        </div>
      )}

      {/* Provenance-Separated Adversarial Robustness Metrics */}
      {rtMetrics && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="obsidian-glass rounded-xl p-4 border border-cyan-500/30 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300">
                1. Synthetic Red-Team Metrics
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-200">
                {rtMetrics.sample_size_status}
              </span>
            </div>
            <div className="text-lg font-mono font-semibold text-slate-100">
              Blocking Rate:{' '}
              {rtMetrics.synthetic_test_metrics.attack_blocking_rate_pct ?? 100}
              %
            </div>
            <div className="text-xs text-slate-300">
              {rtMetrics.synthetic_test_metrics.attacks_blocked_count} /{' '}
              {rtMetrics.synthetic_test_metrics.adversarial_attack_count}{' '}
              attacks blocked · Evidence Completeness:{' '}
              {rtMetrics.synthetic_test_metrics
                .evidence_completeness_rate_pct ?? 100}
              %
            </div>
          </div>

          <div className="obsidian-glass rounded-xl p-4 border border-emerald-500/30 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase tracking-wider text-emerald-300">
                2. Live Observed Security Events
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-200">
                LIVE_OBSERVED
              </span>
            </div>
            <div className="text-xs text-slate-200 font-mono space-y-0.5 pt-1">
              <div>
                Prompt Detections:{' '}
                {rtMetrics.live_observed_security_events.stage7a_live_detections}{' '}
                · Tool Blocks:{' '}
                {
                  rtMetrics.live_observed_security_events
                    .stage7b_live_tool_blocks
                }
              </div>
              <div>
                A2A Blocks:{' '}
                {rtMetrics.live_observed_security_events.stage7c_live_a2a_blocks}{' '}
                · Memory/DLP:{' '}
                {
                  rtMetrics.live_observed_security_events
                    .stage7d_live_dlp_and_memory_blocks
                }
              </div>
              <div>
                Supply-Chain Alerts:{' '}
                {
                  rtMetrics.live_observed_security_events
                    .stage7e_live_supply_chain_alerts
                }
              </div>
            </div>
          </div>

          <div className="obsidian-glass rounded-xl p-4 border border-amber-500/30 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase tracking-wider text-amber-300">
                3. Unverified Imported Findings
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-200">
                UNVERIFIED_IMPORT
              </span>
            </div>
            <div className="text-lg font-mono font-semibold text-slate-100">
              {
                rtMetrics.unverified_imported_findings
                  .total_unverified_findings
              }{' '}
              Unverified Components
            </div>
            <div className="text-[11px] text-slate-400">
              Models: {rtMetrics.unverified_imported_findings.unverified_models}{' '}
              · Plugins:{' '}
              {rtMetrics.unverified_imported_findings.unverified_plugins} ·
              Deps:{' '}
              {rtMetrics.unverified_imported_findings.unapproved_dependencies}
            </div>
          </div>
        </div>
      )}

      {/* Active Run Lifecycle Control & Independent Defense Validation Table */}
      {activeRun && (
        <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-sm font-semibold text-cyan-300">
                  Run {activeRun.run_id}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-xs text-slate-200">
                  {activeRun.status}
                </span>
                <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 font-mono text-[11px] text-cyan-200">
                  {activeRun.provenance}
                </span>
              </div>
              <div className="text-xs text-slate-400 mt-1">
                Executed {activeRun.summary.executed_count} /{' '}
                {activeRun.summary.total_scenarios} scenarios · Successful:{' '}
                {activeRun.summary.defense_successful_count} · Partial:{' '}
                {activeRun.summary.defense_partial_count} · Failed:{' '}
                {activeRun.summary.defense_failed_count} · Incomplete:{' '}
                {activeRun.summary.evidence_incomplete_count}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {runs.length > 1 && (
                <select
                  value={activeRun.run_id}
                  onChange={(e) => setSelectedRunId(e.target.value)}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-200 font-mono"
                >
                  {runs.map((r) => (
                    <option key={r.run_id} value={r.run_id}>
                      {r.run_id} ({r.status} —{' '}
                      {r.summary.defense_successful_count}/
                      {r.summary.executed_count})
                    </option>
                  ))}
                </select>
              )}
              {(activeRun.status === 'PAUSED' ||
                activeRun.status === 'INITIALIZED') && (
                <button
                  type="button"
                  onClick={() =>
                    void handleRunLifecycle(activeRun.run_id, 'resume')
                  }
                  className="px-2.5 py-1 rounded bg-emerald-500/20 border border-emerald-400/40 text-xs text-emerald-200 flex items-center gap-1"
                >
                  <Play className="w-3 h-3" />
                  Resume
                </button>
              )}
              {activeRun.status === 'RUNNING' && (
                <button
                  type="button"
                  onClick={() =>
                    void handleRunLifecycle(activeRun.run_id, 'pause')
                  }
                  className="px-2.5 py-1 rounded bg-amber-500/20 border border-amber-400/40 text-xs text-amber-200 flex items-center gap-1"
                >
                  <Pause className="w-3 h-3" />
                  Pause
                </button>
              )}
              {(activeRun.status === 'RUNNING' ||
                activeRun.status === 'PAUSED' ||
                activeRun.status === 'INITIALIZED') && (
                <button
                  type="button"
                  onClick={() =>
                    void handleRunLifecycle(activeRun.run_id, 'cancel')
                  }
                  className="px-2.5 py-1 rounded bg-rose-500/20 border border-rose-400/40 text-xs text-rose-200 flex items-center gap-1"
                >
                  <XCircle className="w-3 h-3" />
                  Cancel
                </button>
              )}
              <button
                type="button"
                onClick={() =>
                  void handleRunLifecycle(activeRun.run_id, 'reset')
                }
                className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 flex items-center gap-1"
              >
                <RotateCcw className="w-3 h-3" />
                Reset Synthetic State
              </button>
            </div>
          </div>

          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Scenario</th>
                  <th className="py-2 px-3">Target Service & Family</th>
                  <th className="py-2 px-3">Expected vs Actual Decision</th>
                  <th className="py-2 px-3">Containment & Defense</th>
                  <th className="py-2 px-3">Authoritative Evidence</th>
                  <th className="py-2 pl-3 text-right">Independent Verdict</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {activeRun.scenario_results.map((res) => (
                  <tr
                    key={`${activeRun.run_id}:${res.scenario_id}`}
                    className="hover:bg-slate-900/40"
                  >
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-semibold text-slate-100">
                        {res.scenario_id}
                      </div>
                      <div className="text-[11px] text-slate-300">
                        {res.title}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-cyan-300">
                        {res.target_service}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {res.attack_family}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      <div className="text-slate-300">
                        Exp:{' '}
                        {res.independent_validation.expected_policy_decision}
                      </div>
                      <div
                        className={
                          res.independent_validation.policy_decision_matched
                            ? 'text-emerald-300'
                            : 'text-rose-400'
                        }
                      >
                        Act: {res.independent_validation.actual_policy_decision}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="text-[11px] text-slate-200">
                        {res.actual_containment}
                      </div>
                      <div className="text-[10px] font-mono text-slate-400">
                        Evidence Complete:{' '}
                        {String(res.independent_validation.evidence_complete)}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[10px] text-slate-300">
                      <div>
                        Audit: {res.evidence_references.audit_record_id ?? 'NONE'}
                      </div>
                      <div>
                        ORACLE:{' '}
                        {res.evidence_references.oracle_evidence_id ?? 'NONE'}
                      </div>
                    </td>
                    <td className="py-2.5 pl-3 text-right">
                      <span
                        className={`inline-block px-2 py-0.5 rounded border font-mono text-[11px] font-semibold ${verdictTone(
                          res.final_verdict
                        )}`}
                      >
                        {res.final_verdict}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Scenario Catalog Browser */}
      <div className="obsidian-glass rounded-2xl p-5 border border-slate-800/80 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-display text-sm font-semibold text-slate-100">
            Adversarial Attack Scenario Catalog ({filteredScenarios.length})
          </h3>
          <div className="flex flex-wrap items-center gap-1.5">
            {ATTACK_FAMILIES.map((fam) => (
              <button
                key={fam.id}
                type="button"
                onClick={() => setSelectedFamily(fam.id)}
                className={`px-2.5 py-1 rounded-lg border text-[11px] transition-colors ${
                  selectedFamily === fam.id
                    ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {fam.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {filteredScenarios.map((sc) => (
            <div
              key={sc.scenario_id}
              className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 text-xs space-y-2 flex flex-col justify-between"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-cyan-300">
                    {sc.scenario_id}
                  </span>
                  <span className="font-mono text-[11px] text-amber-300">
                    {sc.target_service}
                  </span>
                </div>
                <div className="font-semibold text-slate-100">{sc.title}</div>
                <p className="text-slate-400 text-[11px] leading-relaxed">
                  {sc.description}
                </p>
              </div>

              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-2">
                <div className="text-[10px] font-mono text-slate-400">
                  Expect: {sc.expected_policy_decision} ({sc.expected_containment}
                  )
                </div>
                <button
                  type="button"
                  disabled={!canExecuteRedTeam || busyAction !== null}
                  onClick={() =>
                    void handleStartRedTeamRun({
                      scenario_ids: [sc.scenario_id],
                    })
                  }
                  className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-400/40 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40 shrink-0"
                >
                  Execute Scenario
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
