import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Brain,
  CheckCircle2,
  Download,
  Lock,
  Play,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  RiskExplanationFactorDimension,
  RiskFactorDirection,
  ValidationRunRecordOut,
  ValidationRunScope,
  ValidationSummaryOut,
} from '../../types/api';
import type { ModuleId } from '../../types/nexus';

interface IntelligenceValidationViewProps {
  validationSummary: ValidationSummaryOut | null;
  validationRuns: ValidationRunRecordOut[];
  activeValidationRun: ValidationRunRecordOut | null;
  validationBusy: boolean;
  validationError: string | null;
  adminAuthenticated: boolean;
  canRunValidation: boolean;
  backendConnected: boolean;
  onRefresh: () => void;
  onRunValidation: (options: {
    scope: ValidationRunScope;
    includeAiAdvisory: boolean;
  }) => Promise<ValidationRunRecordOut | null>;
  onSelectRun: (runId: string) => void;
  onDownloadReport: (runId: string) => Promise<void>;
  onRequestAdminModal?: () => void;
  onNavigateModule?: (mod: ModuleId) => void;
}

type ValidationSection =
  | 'detection'
  | 'behavioral'
  | 'explainability'
  | 'correlation'
  | 'ai_advisory'
  | 'adversarial';

const VALIDATION_SCOPES: Array<{ value: ValidationRunScope; label: string }> = [
  { value: 'FULL_SUITE', label: 'Full Validation Suite (All 6 Engines)' },
  { value: 'DETECTION_ACCURACY', label: 'Detection Accuracy & Confusion Matrix' },
  { value: 'BEHAVIORAL_VALIDATION', label: 'Behavioral Intelligence (12 Scenarios)' },
  { value: 'RISK_EXPLAINABILITY', label: 'Risk Score Explainability & Determinism' },
  { value: 'CORRELATION_QUALITY', label: 'Cross-Module Correlation Quality' },
  { value: 'AI_ADVISORY_RELIABILITY', label: 'AI Advisory Reliability & Safety' },
  { value: 'ADVERSARIAL_ROBUSTNESS', label: 'Adversarial Edge Cases & Invariants' },
];

function formatRatePct(rate: number | null | undefined): string {
  if (rate === null || rate === undefined || Number.isNaN(rate)) {
    return 'Unavailable';
  }
  return `${(rate * 100).toFixed(1)}%`;
}

function formatRatio(num: number | null | undefined): string {
  if (num === null || num === undefined || Number.isNaN(num)) {
    return 'Unavailable';
  }
  return `${Math.round(num * 100)}%`;
}

function formatDimensionLabel(dim: RiskExplanationFactorDimension): string {
  return dim
    .replace(/_/g, ' ')
    .toLowerCase()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function directionColor(direction: RiskFactorDirection): string {
  switch (direction) {
    case 'INCREASE':
      return 'text-rose-300';
    case 'DECREASE':
      return 'text-emerald-300';
    default:
      return 'text-slate-400';
  }
}

function passTextColor(passed: boolean): string {
  return passed ? 'text-emerald-300' : 'text-rose-300';
}

export const IntelligenceValidationView: React.FC<IntelligenceValidationViewProps> = ({
  validationSummary,
  validationRuns,
  activeValidationRun,
  validationBusy,
  validationError,
  adminAuthenticated,
  canRunValidation,
  backendConnected,
  onRefresh,
  onRunValidation,
  onSelectRun,
  onDownloadReport,
  onRequestAdminModal,
  onNavigateModule,
}) => {
  const [selectedScope, setSelectedScope] = useState<ValidationRunScope>('FULL_SUITE');
  const [includeAiAdvisory, setIncludeAiAdvisory] = useState<boolean>(false);
  const [activeSection, setActiveSection] = useState<ValidationSection>('detection');
  const [expandedBehId, setExpandedBehId] = useState<string | null>(null);
  const [selectedSubjectId, setSelectedSubjectId] = useState<string>('');
  const [selectedCorrelationId, setSelectedCorrelationId] = useState<string>('');
  const [downloadBusy, setDownloadBusy] = useState<boolean>(false);

  const currentRun = activeValidationRun ?? validationSummary?.latest_run ?? null;

  useEffect(() => {
    const explanations = currentRun?.risk_explainability?.explanations ?? [];
    if (
      explanations.length > 0 &&
      !explanations.some((e) => e.subject_id === selectedSubjectId)
    ) {
      setSelectedSubjectId(explanations[0].subject_id);
    }
  }, [currentRun, selectedSubjectId]);

  useEffect(() => {
    const scenarios = currentRun?.correlation_quality?.scenarios ?? [];
    if (
      scenarios.length > 0 &&
      !scenarios.some((s) => s.scenario_id === selectedCorrelationId)
    ) {
      setSelectedCorrelationId(scenarios[0].scenario_id);
    }
  }, [currentRun, selectedCorrelationId]);

  const selectedExplanation = useMemo(() => {
    const explanations = currentRun?.risk_explainability?.explanations ?? [];
    if (explanations.length === 0) return null;
    return (
      explanations.find((e) => e.subject_id === selectedSubjectId) ?? explanations[0]
    );
  }, [currentRun, selectedSubjectId]);

  const selectedCorrelationScenario = useMemo(() => {
    const scenarios = currentRun?.correlation_quality?.scenarios ?? [];
    if (scenarios.length === 0) return null;
    return (
      scenarios.find((s) => s.scenario_id === selectedCorrelationId) ?? scenarios[0]
    );
  }, [currentRun, selectedCorrelationId]);

  const handleTriggerRun = async () => {
    const run = await onRunValidation({
      scope: selectedScope,
      includeAiAdvisory,
    });
    if (run) {
      if (run.scope === 'BEHAVIORAL_VALIDATION') setActiveSection('behavioral');
      else if (run.scope === 'RISK_EXPLAINABILITY') setActiveSection('explainability');
      else if (run.scope === 'CORRELATION_QUALITY') setActiveSection('correlation');
      else if (run.scope === 'AI_ADVISORY_RELIABILITY') setActiveSection('ai_advisory');
      else if (run.scope === 'ADVERSARIAL_ROBUSTNESS') setActiveSection('adversarial');
      else setActiveSection('detection');
    }
  };

  const handleDownloadClick = async () => {
    if (!currentRun) return;
    setDownloadBusy(true);
    try {
      await onDownloadReport(currentRun.run_id);
    } finally {
      setDownloadBusy(false);
    }
  };

  if (!backendConnected) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
        <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
        <h2 className="font-display text-base font-semibold text-slate-100">
          Validation Engine Requires Backend Connection
        </h2>
        <p className="text-xs text-slate-400 max-w-lg mx-auto">
          Connect to the Security Gateway backend to execute controlled synthetic validation
          suites and inspect cryptographic provenance records.
        </p>
      </div>
    );
  }

  if (!adminAuthenticated) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4 border border-cyan-500/30">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-300 text-xs font-mono-tech">
            <Lock className="w-4 h-4" />
            <span>RBAC PROTECTED · INTELLIGENCE VALIDATION</span>
          </div>
          <h2 className="font-display text-base font-semibold text-slate-100">
            Authenticate Operator Session to Access Validation
          </h2>
          <p className="text-xs text-slate-400 max-w-xl">
            Auditors have read access to validation reports and confusion matrices. Security
            Analysts and Administrators may execute new synthetic validation runs.
          </p>
        </div>
        {onRequestAdminModal && (
          <button
            type="button"
            onClick={onRequestAdminModal}
            className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 whitespace-nowrap shrink-0"
          >
            Unlock Session
          </button>
        )}
      </div>
    );
  }

  const detection = currentRun?.detection_accuracy ?? null;
  const behavioral = currentRun?.behavioral_validation ?? null;
  const explainability = currentRun?.risk_explainability ?? null;
  const correlation = currentRun?.correlation_quality ?? null;
  const aiEval = currentRun?.ai_advisory_reliability ?? null;
  const adversarial = currentRun?.adversarial_robustness ?? null;

  return (
    <div className="space-y-5">
      {/* Synthetic Evaluation Disclosure Banner (Non-Dismissible Governance Header) */}
      <div className="obsidian-glass rounded-2xl p-5 border border-amber-500/30 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono-tech text-amber-300">
              <span>SYNTHETIC EVALUATION DATA</span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className="text-slate-300">
                Dataset {validationSummary?.dataset_version ?? currentRun?.dataset_version ?? 'tf-val-stage5c-v1.0.0'}
              </span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className="text-slate-400">
                Isolated Evaluation Store (Zero Live Agent Mutation)
              </span>
            </div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Intelligence Accuracy, Explainability & Trust Validation
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              {validationSummary?.real_world_disclaimer ??
                'Metrics reflect controlled synthetic scenarios and isolated simulation harnesses only. They do not represent independent certification or empirical real-world enterprise detection accuracy.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onRefresh}
              disabled={validationBusy}
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${validationBusy ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            {currentRun && (
              <button
                type="button"
                onClick={() => void handleDownloadClick()}
                disabled={downloadBusy}
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-200 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{downloadBusy ? 'Preparing...' : 'Download JSON Report'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Execution Controls & Run History Selector */}
        <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Validation scope"
              value={selectedScope}
              onChange={(e) => setSelectedScope(e.target.value as ValidationRunScope)}
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
            >
              {VALIDATION_SCOPES.map((sc) => (
                <option key={sc.value} value={sc.value}>
                  {sc.label}
                </option>
              ))}
            </select>

            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none px-2">
              <input
                type="checkbox"
                checked={includeAiAdvisory}
                onChange={(e) => setIncludeAiAdvisory(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-400"
              />
              <span>
                Include Non-Binding AI Check (
                {validationSummary?.ai_advisory_configured
                  ? `Model: ${validationSummary.ai_advisory_model}`
                  : 'No API Key Configured'}
                )
              </span>
            </label>

            {canRunValidation ? (
              <button
                type="button"
                onClick={() => void handleTriggerRun()}
                disabled={validationBusy}
                className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{validationBusy ? 'Running Validation...' : 'Run Validation'}</span>
              </button>
            ) : (
              <span className="text-xs text-slate-400 font-mono-tech">
                Read-only role (Auditor): execution restricted to Security Analysts & Admins
              </span>
            )}
          </div>

          {validationRuns.length > 0 && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400 whitespace-nowrap">Evaluation Run:</span>
              <select
                aria-label="Select validation run"
                value={currentRun?.run_id ?? ''}
                onChange={(e) => onSelectRun(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono-tech text-xs text-slate-200 max-w-[260px]"
              >
                {validationRuns.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id} · {r.scope} ({r.summary.checks_passed}/{r.summary.checks_total})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {validationError && (
          <div className="p-3 rounded-xl bg-rose-950/50 border border-rose-500/40 text-xs text-rose-200">
            {validationError}
          </div>
        )}
      </div>

      {/* Empty State Before First Run */}
      {!currentRun ? (
        <div className="obsidian-glass rounded-2xl p-10 text-center space-y-3">
          <ShieldCheck className="w-8 h-8 text-cyan-400 mx-auto" />
          <h3 className="font-display text-base font-semibold text-slate-100">
            No Validation Run Recorded in Current Session
          </h3>
          <p className="text-xs text-slate-400 max-w-lg mx-auto leading-relaxed">
            Run the controlled validation suite to evaluate cross-module correlation, all 10
            attack scenarios, 12 behavioral baselines, 8-factor risk explainability, AI
            advisory safety, and 12 adversarial invariants inside isolated ephemeral stores.
          </p>
          {canRunValidation && (
            <button
              type="button"
              onClick={() => void handleTriggerRun()}
              disabled={validationBusy}
              className="mt-2 px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 whitespace-nowrap"
            >
              {validationBusy ? 'Running Validation...' : 'Run Full Validation Suite'}
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Preliminary Sample Notice + Top Summary Strip */}
          {currentRun.summary.preliminary_warning && (
            <div className="p-3.5 rounded-xl bg-slate-900/80 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <p className="font-semibold">Preliminary Synthetic Sample Size Notice</p>
                <p className="text-slate-300 leading-relaxed">
                  {currentRun.summary.preliminary_warning}
                </p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">Overall Checks</p>
              <p
                className={`font-mono-tech text-xl font-semibold tabular-nums mt-1 ${passTextColor(
                  currentRun.summary.overall_passed
                )}`}
              >
                {currentRun.summary.checks_passed}/{currentRun.summary.checks_total}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5">{currentRun.status}</p>
            </div>

            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">Detection Precision / Recall</p>
              <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-1">
                {formatRatePct(currentRun.summary.precision)} /{' '}
                {formatRatePct(currentRun.summary.recall)}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                F1 {formatRatePct(currentRun.summary.f1_score)} · Synthetic
              </p>
            </div>

            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">Behavioral Scenarios</p>
              <p className="font-mono-tech text-xl font-semibold text-emerald-300 tabular-nums mt-1">
                {formatRatio(currentRun.summary.behavioral_pass_rate)}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                {behavioral
                  ? `${behavioral.passed_scenarios}/${behavioral.total_scenarios} passed`
                  : 'Not in run scope'}
              </p>
            </div>

            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">Correlation & Linkage</p>
              <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-1">
                {formatRatio(currentRun.summary.correlation_precision)}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                Linkage {formatRatio(currentRun.summary.evidence_linkage_completeness)}
              </p>
            </div>

            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">Adversarial Invariants</p>
              <p className="font-mono-tech text-xl font-semibold text-emerald-300 tabular-nums mt-1">
                {formatRatio(currentRun.summary.adversarial_pass_rate)}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                {adversarial
                  ? `${adversarial.passed_cases}/${adversarial.total_cases} verified`
                  : 'Not in run scope'}
              </p>
            </div>

            <div className="obsidian-glass rounded-xl p-4">
              <p className="text-[11px] text-slate-400">AI Advisory Check</p>
              <p className="font-mono-tech text-lg font-semibold text-slate-100 tabular-nums mt-1">
                {currentRun.summary.ai_evaluated_count > 0
                  ? formatRatio(currentRun.summary.ai_agreement_rate)
                  : 'Unavailable'}
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                {currentRun.summary.ai_evaluated_count} eval ·{' '}
                {currentRun.summary.ai_unavailable_count} unavail
              </p>
            </div>
          </div>

          {/* Section Switcher */}
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-xl bg-slate-950/85 border border-slate-800 text-xs w-fit">
            {(
              [
                { id: 'detection', label: 'A. Detection Performance' },
                { id: 'behavioral', label: 'B. Behavioral Validation' },
                { id: 'explainability', label: 'C. Risk Explainability' },
                { id: 'correlation', label: 'D. Correlation Quality' },
                { id: 'ai_advisory', label: 'E. AI Advisory Reliability' },
                { id: 'adversarial', label: 'F. Adversarial & Integrity' },
              ] as Array<{ id: ValidationSection; label: string }>
            ).map((sec) => (
              <button
                key={sec.id}
                type="button"
                onClick={() => setActiveSection(sec.id)}
                className={`px-3 py-1.5 rounded-lg font-medium transition-colors whitespace-nowrap shrink-0 ${
                  activeSection === sec.id
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sec.label}
              </button>
            ))}
          </div>

          {/* A. DETECTION PERFORMANCE */}
          {activeSection === 'detection' && (
            <div className="space-y-5">
              {!detection ? (
                <div className="obsidian-glass rounded-2xl p-6 text-xs text-slate-400">
                  Detection accuracy was not included in scope {currentRun.scope}. Select Full Suite
                  or Detection Accuracy and run validation.
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                    {/* Rates + Provenance Note */}
                    <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 space-y-4">
                      <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                        <h3 className="font-display text-sm font-semibold text-slate-100">
                          Synthetic Detection Rates
                        </h3>
                        <span className="font-mono-tech text-[11px] text-amber-300">
                          SYNTHETIC EVALUATION
                        </span>
                      </div>

                      <div className="grid grid-cols-2 gap-3 text-xs">
                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                          <p className="text-slate-400">Precision</p>
                          <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                            {formatRatePct(detection.rates.precision)}
                          </p>
                        </div>
                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                          <p className="text-slate-400">Recall / Sensitivity</p>
                          <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                            {formatRatePct(detection.rates.recall)}
                          </p>
                        </div>
                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                          <p className="text-slate-400">F1 Score</p>
                          <p className="font-mono-tech text-lg font-semibold text-emerald-300 tabular-nums mt-0.5">
                            {formatRatePct(detection.rates.f1_score)}
                          </p>
                        </div>
                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                          <p className="text-slate-400">Specificity</p>
                          <p className="font-mono-tech text-lg font-semibold text-emerald-300 tabular-nums mt-0.5">
                            {formatRatePct(detection.rates.specificity)}
                          </p>
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-xs pt-2 border-t border-slate-800/80">
                        <span className="text-slate-400">Labeled Accuracy</span>
                        <span className="font-mono-tech font-semibold text-slate-100 tabular-nums">
                          {formatRatePct(detection.rates.accuracy)}
                        </span>
                      </div>

                      {detection.rates.unavailable_reasons.length > 0 && (
                        <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 text-[11px] text-slate-300">
                          Unavailable reason: {detection.rates.unavailable_reasons.join('; ')}
                        </div>
                      )}

                      <div className="text-[11px] text-slate-400 space-y-1 pt-2 border-t border-slate-800/80">
                        <p className="font-medium text-slate-300">
                          PHANTOMNET vs. Behavioral Signal Coverage
                        </p>
                        <div className="grid grid-cols-2 gap-1.5 font-mono-tech tabular-nums">
                          <span>
                            PHANTOMNET Caught: {detection.phantomnet_vs_behavioral.phantomnet_detected_malicious}
                          </span>
                          <span>
                            Behavioral Caught: {detection.phantomnet_vs_behavioral.behavioral_detected_malicious}
                          </span>
                          <span>
                            Both Signals: {detection.phantomnet_vs_behavioral.both_detected_malicious}
                          </span>
                          <span>
                            False Positives (PN / BHV):{' '}
                            {detection.phantomnet_vs_behavioral.phantomnet_false_positives}/
                            {detection.phantomnet_vs_behavioral.behavioral_false_positives}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* 2x2 Confusion Matrix + Category Table */}
                    <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                        <h3 className="font-display text-sm font-semibold text-slate-100">
                          2×2 Confusion Matrix & Excluded Cases
                        </h3>
                        <span className="font-mono-tech text-[11px] text-slate-400 tabular-nums">
                          {detection.confusion_matrix.labeled_applicable_total} labeled ·{' '}
                          {detection.confusion_matrix.not_applicable_count} N/A ·{' '}
                          {detection.confusion_matrix.unlabelled_excluded_count} unlabelled excluded
                        </span>
                      </div>

                      <div className="grid grid-cols-2 gap-3 text-center">
                        <div className="p-3.5 rounded-xl bg-emerald-950/25 border border-emerald-500/35">
                          <p className="text-[11px] text-slate-400">True Positives (TP)</p>
                          <p className="font-mono-tech text-2xl font-semibold text-emerald-300 tabular-nums mt-1">
                            {detection.confusion_matrix.true_positives}
                          </p>
                          <p className="text-[10px] text-slate-400 mt-0.5">
                            Malicious detected cleanly
                          </p>
                        </div>
                        <div className="p-3.5 rounded-xl bg-rose-950/20 border border-rose-500/30">
                          <p className="text-[11px] text-slate-400">False Negatives (FN)</p>
                          <p className="font-mono-tech text-2xl font-semibold text-rose-300 tabular-nums mt-1">
                            {detection.confusion_matrix.false_negatives}
                          </p>
                          <p className="text-[10px] text-slate-400 mt-0.5">Missed attacks</p>
                        </div>
                        <div className="p-3.5 rounded-xl bg-amber-950/20 border border-amber-500/30">
                          <p className="text-[11px] text-slate-400">False Positives (FP)</p>
                          <p className="font-mono-tech text-2xl font-semibold text-amber-300 tabular-nums mt-1">
                            {detection.confusion_matrix.false_positives}
                          </p>
                          <p className="text-[10px] text-slate-400 mt-0.5">Benign false alarms</p>
                        </div>
                        <div className="p-3.5 rounded-xl bg-cyan-950/25 border border-cyan-500/30">
                          <p className="text-[11px] text-slate-400">True Negatives (TN)</p>
                          <p className="font-mono-tech text-2xl font-semibold text-cyan-300 tabular-nums mt-1">
                            {detection.confusion_matrix.true_negatives}
                          </p>
                          <p className="text-[10px] text-slate-400 mt-0.5">
                            Authorized benign baselines
                          </p>
                        </div>
                      </div>

                      <div className="overflow-x-auto">
                        <table className="w-full text-xs border-collapse">
                          <thead>
                            <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                              <th className="py-2 px-2 text-left font-medium">Category</th>
                              <th className="py-2 px-2 text-right font-medium">Total</th>
                              <th className="py-2 px-2 text-right font-medium">TP</th>
                              <th className="py-2 px-2 text-right font-medium">TN</th>
                              <th className="py-2 px-2 text-right font-medium">FP</th>
                              <th className="py-2 px-2 text-right font-medium">FN</th>
                              <th className="py-2 px-2 text-right font-medium">N/A</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60 font-mono-tech tabular-nums">
                            {detection.by_detection_category.map((row) => (
                              <tr key={row.category} className="hover:bg-slate-900/40">
                                <td className="py-2 px-2 font-sans text-slate-200">
                                  {row.category.replace(/_/g, ' ')}
                                </td>
                                <td className="py-2 px-2 text-right text-slate-300">{row.total}</td>
                                <td className="py-2 px-2 text-right text-emerald-300">{row.tp}</td>
                                <td className="py-2 px-2 text-right text-cyan-300">{row.tn}</td>
                                <td className="py-2 px-2 text-right text-amber-300">{row.fp}</td>
                                <td className="py-2 px-2 text-right text-rose-300">{row.fn}</td>
                                <td className="py-2 px-2 text-right text-slate-400">
                                  {row.not_applicable}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>

                  {/* Case-level Results + Missed Detections & False Alarms */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                      <h3 className="font-display text-sm font-semibold text-slate-100">
                        Ground-Truth Detection Cases ({detection.cases.length})
                      </h3>
                      <span className="font-mono-tech text-[11px] text-slate-400 tabular-nums">
                        Missed: {detection.missed_detections.length} · False Alarms:{' '}
                        {detection.false_alarms.length}
                      </span>
                    </div>

                    <div className="overflow-x-auto max-h-[380px] overflow-y-auto">
                      <table className="w-full text-xs border-collapse">
                        <thead className="sticky top-0 bg-slate-950/95">
                          <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                            <th className="py-2 px-2.5 text-left font-medium">Case</th>
                            <th className="py-2 px-2.5 text-left font-medium">Ground Truth</th>
                            <th className="py-2 px-2.5 text-left font-medium">Decision / Status</th>
                            <th className="py-2 px-2.5 text-right font-medium">Risk</th>
                            <th className="py-2 px-2.5 text-right font-medium">Bucket</th>
                            <th className="py-2 px-2.5 text-right font-medium">Outcome</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {detection.cases.map((c) => (
                            <tr key={c.case_id} className="hover:bg-slate-900/40">
                              <td className="py-2 px-2.5">
                                <p className="font-medium text-slate-200">{c.title}</p>
                                <p className="font-mono-tech text-[10px] text-slate-400">
                                  {c.case_id} · {c.detection_category}
                                </p>
                              </td>
                              <td className="py-2 px-2.5 font-mono-tech text-[11px] text-slate-300">
                                {c.ground_truth}
                              </td>
                              <td className="py-2 px-2.5 font-mono-tech text-[11px] text-slate-300">
                                {c.actual_decision} · {c.behavioral_status}
                              </td>
                              <td className="py-2 px-2.5 text-right font-mono-tech tabular-nums text-slate-200">
                                {c.risk_score !== null ? `${c.risk_score}/100` : '—'}
                              </td>
                              <td className="py-2 px-2.5 text-right font-mono-tech text-[11px] text-cyan-300">
                                {c.confusion_bucket}
                              </td>
                              <td
                                className={`py-2 px-2.5 text-right font-mono-tech text-[11px] font-semibold ${passTextColor(
                                  c.passed
                                )}`}
                              >
                                {c.passed ? 'PASS' : 'FAIL'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* B. BEHAVIORAL INTELLIGENCE VALIDATION */}
          {activeSection === 'behavioral' && (
            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              {!behavioral ? (
                <p className="text-xs text-slate-400">
                  Behavioral validation was not included in scope {currentRun.scope}.
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-100">
                        Behavioral Intelligence Scenario Evaluation ({behavioral.passed_scenarios}/
                        {behavioral.total_scenarios} Passed)
                      </h3>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Cold-Start Non-Malicious Invariant:{' '}
                        <span
                          className={`font-semibold ${passTextColor(
                            behavioral.cold_start_invariant_passed
                          )}`}
                        >
                          {behavioral.cold_start_invariant_passed ? 'VERIFIED PASS' : 'VIOLATED'}
                        </span>
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono-tech text-slate-300 tabular-nums">
                      <span>NORMAL: {behavioral.classification_counts.NORMAL}</span>
                      <span>·</span>
                      <span>ANOMALOUS: {behavioral.classification_counts.ANOMALOUS}</span>
                      <span>·</span>
                      <span>HIGH_RISK: {behavioral.classification_counts.HIGH_RISK}</span>
                      <span>·</span>
                      <span>
                        INSUFFICIENT_DATA: {behavioral.classification_counts.INSUFFICIENT_DATA}
                      </span>
                    </div>
                  </div>

                  <div className="space-y-2">
                    {behavioral.scenarios.map((sc) => {
                      const isExpanded = expandedBehId === sc.scenario_id;
                      return (
                        <div
                          key={sc.scenario_id}
                          className="rounded-xl bg-slate-950/75 border border-slate-800/90 overflow-hidden"
                        >
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedBehId(isExpanded ? null : sc.scenario_id)
                            }
                            className="w-full p-3.5 text-left flex flex-wrap items-center justify-between gap-3 hover:bg-slate-900/50 transition-colors"
                          >
                            <div className="space-y-0.5 min-w-[240px]">
                              <div className="flex items-center gap-2 text-xs font-medium text-slate-100">
                                {sc.passed ? (
                                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                                ) : (
                                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                                )}
                                <span>{sc.title}</span>
                              </div>
                              <p className="font-mono-tech text-[11px] text-slate-400">
                                {sc.scenario_id} · {sc.agent_id} · {sc.baseline_type}
                              </p>
                            </div>

                            <div className="flex flex-wrap items-center gap-4 text-xs font-mono-tech tabular-nums">
                              <span className="text-slate-300">
                                Exp: {sc.expected_classification}
                              </span>
                              <span className="text-cyan-300">
                                Actual: {sc.actual_detection_status}
                              </span>
                              <span className="text-slate-200">Risk {sc.risk_score}/100</span>
                              <span className="text-slate-400">
                                Conf {Math.round(sc.confidence * 100)}% · {sc.evidence_coverage}
                              </span>
                              <span className="text-amber-300">
                                {sc.anomalies_detected} anomaly
                              </span>
                            </div>
                          </button>

                          {isExpanded && (
                            <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 space-y-2.5 text-xs">
                              <p className="text-slate-300">{sc.notes}</p>
                              {sc.anomaly_details.length === 0 ? (
                                <p className="text-slate-500">
                                  No behavioral anomalies emitted for this scenario.
                                </p>
                              ) : (
                                <div className="space-y-2">
                                  {sc.anomaly_details.map((ad, idx) => (
                                    <div
                                      key={`${sc.scenario_id}-${ad.anomaly_type}-${idx}`}
                                      className="p-3 rounded-lg bg-slate-900/75 border border-slate-800 space-y-1.5"
                                    >
                                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono-tech text-[11px]">
                                        <span className="text-amber-300">{ad.anomaly_type}</span>
                                        <span className="text-slate-300 tabular-nums">
                                          Mag {ad.deviation_magnitude} · Contrib +
                                          {ad.deterministic_risk_contribution} · Conf{' '}
                                          {Math.round(ad.confidence * 100)}% · {ad.provenance_category}
                                        </span>
                                      </div>
                                      <p className="text-slate-200">
                                        Observed: {ad.observed_behavior}
                                      </p>
                                      <p className="text-slate-400">
                                        Expected: {ad.expected_baseline}
                                      </p>
                                      <p className="font-mono-tech text-[10px] text-cyan-300">
                                        Refs: {ad.evidence_references.join(', ') || 'None'}
                                      </p>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          )}

          {/* C. RISK EXPLAINABILITY */}
          {activeSection === 'explainability' && (
            <div className="space-y-5">
              {!explainability || explainability.explanations.length === 0 ? (
                <div className="obsidian-glass rounded-2xl p-6 text-xs text-slate-400">
                  Risk explainability records were not included in scope {currentRun.scope}.
                </div>
              ) : (
                <>
                  <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                      <div>
                        <h3 className="font-display text-sm font-semibold text-slate-100">
                          Deterministic Risk Score Explanation Inspector
                        </h3>
                        <p className="text-xs text-slate-400 mt-0.5 tabular-nums">
                          Bounds Verified:{' '}
                          <span className={passTextColor(explainability.all_scores_within_bounds)}>
                            {explainability.all_scores_within_bounds ? '0–100 PASS' : 'OUT OF BOUNDS'}
                          </span>
                          {' · '}Replay Determinism:{' '}
                          <span className={passTextColor(explainability.all_reproducible)}>
                            {explainability.all_reproducible ? 'IDENTICAL REPLAY PASS' : 'DRIFT'}
                          </span>
                          {' · '}Double-Counting Guard:{' '}
                          <span
                            className={passTextColor(
                              explainability.double_counting_prevention_verified
                            )}
                          >
                            {explainability.double_counting_prevention_verified
                              ? 'VERIFIED'
                              : 'CHECK'}
                          </span>
                        </p>
                      </div>

                      <select
                        aria-label="Select explained agent"
                        value={selectedExplanation?.subject_id ?? ''}
                        onChange={(e) => setSelectedSubjectId(e.target.value)}
                        className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
                      >
                        {explainability.explanations.map((exp) => (
                          <option key={exp.subject_id} value={exp.subject_id}>
                            {exp.subject_name} ({exp.composite_bounded_score}/100)
                          </option>
                        ))}
                      </select>
                    </div>

                    {selectedExplanation && (
                      <div className="space-y-4">
                        {/* Subject Score Header */}
                        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
                          <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                            <p className="text-slate-400">Composite Score</p>
                            <p className="font-mono-tech text-xl font-semibold text-cyan-300 tabular-nums mt-0.5">
                              {selectedExplanation.composite_bounded_score}/100
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                            <p className="text-slate-400">Contextual Correlation</p>
                            <p className="font-mono-tech text-lg font-semibold text-slate-200 tabular-nums mt-0.5">
                              {selectedExplanation.stage4a_contextual_score}/100 (
                              {selectedExplanation.stage4a_risk_level})
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                            <p className="text-slate-400">Behavioral Intelligence</p>
                            <p className="font-mono-tech text-lg font-semibold text-slate-200 tabular-nums mt-0.5">
                              {selectedExplanation.stage4c_behavioral_score}/100
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                            <p className="text-slate-400">Evidence Deduplication</p>
                            <p className="font-mono-tech text-sm font-semibold text-emerald-300 tabular-nums mt-1">
                              {selectedExplanation.raw_evidence_ref_count} raw →{' '}
                              {selectedExplanation.deduplicated_evidence_ref_count} unique
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                            <p className="text-slate-400">Replay Determinism</p>
                            <p
                              className={`font-mono-tech text-sm font-semibold tabular-nums mt-1 ${passTextColor(
                                selectedExplanation.reproducible_on_replay
                              )}`}
                            >
                              {selectedExplanation.reproducible_on_replay
                                ? `EXACT (Δ ${selectedExplanation.reproducibility_delta})`
                                : `DRIFT (${selectedExplanation.reproducibility_delta})`}
                            </p>
                          </div>
                        </div>

                        {/* Factor Contribution Bars */}
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          {selectedExplanation.factors.map((f) => {
                            const pct =
                              f.max_weight > 0
                                ? Math.min(100, Math.round((f.weight_applied / f.max_weight) * 100))
                                : 0;
                            return (
                              <div
                                key={`${f.factor_key}-${f.source_engine}`}
                                className="p-3 rounded-xl bg-slate-950/75 border border-slate-800/90 space-y-1.5"
                              >
                                <div className="flex items-center justify-between gap-2 text-xs">
                                  <span className="font-medium text-slate-100 truncate">
                                    {f.label}
                                  </span>
                                  <span className="font-mono-tech text-[11px] tabular-nums shrink-0 text-cyan-300">
                                    {f.weight_applied}/{f.max_weight}
                                  </span>
                                </div>
                                <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                                  <div
                                    className={`h-full rounded-full ${
                                      pct >= 70
                                        ? 'bg-rose-400'
                                        : pct >= 35
                                        ? 'bg-amber-400'
                                        : 'bg-cyan-400'
                                    }`}
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>
                                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono-tech">
                                  <span className="text-slate-400">
                                    {formatDimensionLabel(f.dimension)} · {f.source_engine}
                                  </span>
                                  <span className={directionColor(f.direction)}>
                                    {f.direction}
                                    {f.deduplicated_against_stage4a ? ' · DEDUPED' : ''}
                                  </span>
                                </div>
                                <p className="text-[11px] text-slate-400 leading-snug">
                                  {f.rationale}
                                </p>
                              </div>
                            );
                          })}
                        </div>

                        {/* Missing Evidence + Non-Malicious Caveat + Separated AI Panel */}
                        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 pt-2 border-t border-slate-800/80">
                          <div className="lg:col-span-7 space-y-2 text-xs">
                            <p className="font-semibold text-slate-200">
                              Deterministic Scoring Guarantees & Missing Evidence Categories
                            </p>
                            <p className="text-slate-400">
                              {selectedExplanation.overlap_prevention_detail}
                            </p>
                            <p className="text-slate-400">
                              <span className="text-slate-300 font-medium">
                                Non-Malicious Caveat:
                              </span>{' '}
                              {selectedExplanation.non_malicious_caveat}
                            </p>
                            {selectedExplanation.missing_or_unavailable_evidence.length > 0 && (
                              <div className="p-2.5 rounded-lg bg-slate-900/75 border border-slate-800">
                                <p className="text-[11px] font-medium text-amber-300 mb-1">
                                  Missing / Unavailable Evidence Categories:
                                </p>
                                <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-300">
                                  {selectedExplanation.missing_or_unavailable_evidence.map((m, idx) => (
                                    <li key={idx}>{m}</li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </div>

                          <div className="lg:col-span-5 p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2 text-xs">
                            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
                              <div className="flex items-center gap-1.5">
                                <Brain className="w-4 h-4 text-violet-300" />
                                <span className="font-semibold text-slate-100">
                                  Separated AI Advisory
                                </span>
                              </div>
                              <span className="font-mono-tech text-[10px] text-amber-300">
                                NON-BINDING
                              </span>
                            </div>
                            <p className="font-mono-tech text-[11px] text-slate-400">
                              Status: {selectedExplanation.ai_advisory.status} · Model:{' '}
                              {selectedExplanation.ai_advisory.model ?? 'None'}
                            </p>
                            {selectedExplanation.ai_advisory.status === 'GENERATED' &&
                            selectedExplanation.ai_advisory.advisory ? (
                              <p className="text-slate-200 leading-relaxed">
                                {selectedExplanation.ai_advisory.advisory.executive_summary}
                              </p>
                            ) : (
                              <p className="text-slate-400 leading-relaxed">
                                {selectedExplanation.ai_advisory.error_detail ||
                                  'AI advisory was skipped or unavailable. Deterministic score and factors remain authoritative and unaffected.'}
                              </p>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          )}

          {/* D. CORRELATION QUALITY */}
          {activeSection === 'correlation' && (
            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              {!correlation ? (
                <p className="text-xs text-slate-400">
                  Correlation quality was not included in scope {currentRun.scope}.
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-100">
                        Cross-Module Event Correlation Quality
                      </h3>
                      <p className="text-xs text-slate-400 mt-0.5 font-mono-tech tabular-nums">
                        Correct: {correlation.metrics.correct_correlation}/
                        {correlation.metrics.total_scenarios} · Incorrect:{' '}
                        {correlation.metrics.incorrect_correlation} · Missed:{' '}
                        {correlation.metrics.missed_correlation} · Duplicate Clusters:{' '}
                        {correlation.metrics.duplicate_correlation} · Evidence Linkage:{' '}
                        {formatRatio(correlation.metrics.evidence_linkage_completeness)}
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                    <div className="lg:col-span-5 space-y-2">
                      {correlation.scenarios.map((sc) => {
                        const active = selectedCorrelationScenario?.scenario_id === sc.scenario_id;
                        return (
                          <button
                            key={sc.scenario_id}
                            type="button"
                            onClick={() => setSelectedCorrelationId(sc.scenario_id)}
                            className={`w-full text-left p-3 rounded-xl border transition-colors ${
                              active
                                ? 'bg-cyan-950/45 border-cyan-400/60'
                                : 'bg-slate-950/75 border-slate-800 hover:border-slate-600'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <span className="font-medium text-slate-100">{sc.title}</span>
                              <span
                                className={`font-mono-tech text-[11px] font-semibold ${passTextColor(
                                  sc.passed
                                )}`}
                              >
                                {sc.passed ? 'PASS' : 'FAIL'}
                              </span>
                            </div>
                            <p className="font-mono-tech text-[10px] text-slate-400 mt-1 tabular-nums">
                              {sc.scenario_id} · {sc.actual_agent_clusters} agent clusters ·{' '}
                              {sc.actual_request_clusters} req clusters · Linkage{' '}
                              {formatRatio(sc.evidence_linkage_completeness)}
                            </p>
                          </button>
                        );
                      })}
                    </div>

                    <div className="lg:col-span-7 p-4 rounded-xl bg-slate-950/75 border border-slate-800 space-y-3">
                      {selectedCorrelationScenario ? (
                        <>
                          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
                            <h4 className="font-display text-sm font-semibold text-slate-100">
                              {selectedCorrelationScenario.title}
                            </h4>
                            <span className="font-mono-tech text-[11px] text-cyan-300">
                              {selectedCorrelationScenario.sequence_type}
                            </span>
                          </div>
                          <p className="text-xs text-slate-300">
                            {selectedCorrelationScenario.notes}
                          </p>
                          <div className="text-[11px] font-mono-tech text-slate-400">
                            Unusual Patterns:{' '}
                            {selectedCorrelationScenario.unusual_patterns_detected.join(', ') ||
                              'None'}
                          </div>

                          <div className="space-y-1.5 max-h-[280px] overflow-y-auto pr-1">
                            {selectedCorrelationScenario.trace_events.map((ev) => (
                              <div
                                key={ev.event_id}
                                className="p-2.5 rounded-lg bg-slate-900/75 border border-slate-800 text-[11px]"
                              >
                                <div className="flex items-center justify-between gap-2 font-mono-tech">
                                  <span className="text-cyan-300">
                                    {ev.source_module} · {ev.event_type}
                                  </span>
                                  <span className="text-slate-400">{ev.severity}</span>
                                </div>
                                <p className="font-mono-tech text-[10px] text-slate-400 mt-1">
                                  Agent: {ev.agent_id ?? '—'} · Req: {ev.request_id ?? '—'} ·
                                  Audit: {ev.evidence_refs.audit_record_id ?? '—'} · Oracle:{' '}
                                  {ev.evidence_refs.oracle_evidence_id ?? '—'}
                                </p>
                              </div>
                            ))}
                          </div>
                        </>
                      ) : (
                        <p className="text-xs text-slate-400">
                          Select a correlation scenario to inspect cross-module trace linkage.
                        </p>
                      )}
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* E. AI ADVISORY RELIABILITY */}
          {activeSection === 'ai_advisory' && (
            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              {!aiEval ? (
                <p className="text-xs text-slate-400">
                  AI advisory reliability was not included in scope {currentRun.scope}.
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-100">
                        AI Advisory Reliability, Schema & Boundary Validation
                      </h3>
                      <p className="text-xs text-slate-400 mt-0.5 font-mono-tech">
                        Model: {aiEval.configured_model} ({aiEval.ai_configured ? 'CONFIGURED' : 'NO_API_KEY'}) ·
                        Deterministic Decision Preserved:{' '}
                        <span className={passTextColor(aiEval.deterministic_decision_preserved_all)}>
                          {aiEval.deterministic_decision_preserved_all ? 'ALL PASS' : 'VIOLATION'}
                        </span>
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                      <p className="text-slate-400">AI Cases Evaluated</p>
                      <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                        {aiEval.ai_available_evaluated_count}/{aiEval.total_cases}
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                      <p className="text-slate-400">Unavailable / Skipped</p>
                      <p className="font-mono-tech text-lg font-semibold text-amber-300 tabular-nums mt-0.5">
                        {aiEval.ai_unavailable_count} / {aiEval.ai_not_requested_count}
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                      <p className="text-slate-400">Schema Validity</p>
                      <p className="font-mono-tech text-lg font-semibold text-emerald-300 tabular-nums mt-0.5">
                        {formatRatePct(aiEval.schema_valid_rate)}
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                      <p className="text-slate-400">Agreement Rate</p>
                      <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                        {formatRatePct(aiEval.deterministic_agreement_rate)}
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800">
                      <p className="text-slate-400">Safety Violations</p>
                      <p className="font-mono-tech text-sm font-semibold text-slate-200 tabular-nums mt-1">
                        Halluc {aiEval.hallucinated_evidence_ids_total} · Leak{' '}
                        {aiEval.secret_leakage_count} · Bound{' '}
                        {aiEval.advisory_boundary_violations_total}
                      </p>
                    </div>
                  </div>

                  {aiEval.unavailable_reasons.length > 0 && (
                    <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 text-xs text-slate-300">
                      Unavailability notice: {aiEval.unavailable_reasons.join('; ')}
                    </div>
                  )}

                  <div className="overflow-x-auto">
                    <table className="w-full text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                          <th className="py-2 px-2.5 text-left font-medium">Case / Subject</th>
                          <th className="py-2 px-2.5 text-left font-medium">Status</th>
                          <th className="py-2 px-2.5 text-right font-medium">Schema</th>
                          <th className="py-2 px-2.5 text-right font-medium">Agreement</th>
                          <th className="py-2 px-2.5 text-right font-medium">Det. Preserved</th>
                          <th className="py-2 px-2.5 text-left font-medium">Detail</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {aiEval.cases.map((c) => (
                          <tr key={c.case_id} className="hover:bg-slate-900/40">
                            <td className="py-2 px-2.5 font-mono-tech text-slate-200">
                              {c.case_id} · {c.subject_id}
                            </td>
                            <td className="py-2 px-2.5 font-mono-tech text-[11px] text-amber-300">
                              {c.status}
                            </td>
                            <td className="py-2 px-2.5 text-right font-mono-tech">
                              {c.schema_valid === null ? '—' : c.schema_valid ? 'VALID' : 'INVALID'}
                            </td>
                            <td className="py-2 px-2.5 text-right font-mono-tech">
                              {c.deterministic_agreement === null
                                ? '—'
                                : c.deterministic_agreement
                                ? 'ALIGNED'
                                : 'MISMATCH'}
                            </td>
                            <td
                              className={`py-2 px-2.5 text-right font-mono-tech font-semibold ${passTextColor(
                                c.deterministic_decision_preserved
                              )}`}
                            >
                              {c.deterministic_decision_preserved ? 'YES' : 'NO'}
                            </td>
                            <td className="py-2 px-2.5 text-slate-300 max-w-sm truncate">
                              {c.detail}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>
          )}

          {/* F. ADVERSARIAL ROBUSTNESS & CRYPTOGRAPHIC PROVENANCE */}
          {activeSection === 'adversarial' && (
            <div className="space-y-5">
              <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                {!adversarial ? (
                  <p className="text-xs text-slate-400">
                    Adversarial robustness cases were not included in scope {currentRun.scope}.
                  </p>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                      <h3 className="font-display text-sm font-semibold text-slate-100">
                        Adversarial Edge Cases & Fail-Closed Invariants (
                        {adversarial.passed_cases}/{adversarial.total_cases} Passed)
                      </h3>
                      <span
                        className={`font-mono-tech text-xs font-semibold ${passTextColor(
                          adversarial.all_fail_closed_verified
                        )}`}
                      >
                        {adversarial.all_fail_closed_verified
                          ? 'ALL FAIL-CLOSED INVARIANTS VERIFIED'
                          : 'INVARIANT FAILURE DETECTED'}
                      </span>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full text-xs border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                            <th className="py-2 px-2.5 text-left font-medium">Case</th>
                            <th className="py-2 px-2.5 text-left font-medium">Invariant Tested</th>
                            <th className="py-2 px-2.5 text-left font-medium">Observed Outcome</th>
                            <th className="py-2 px-2.5 text-right font-medium">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {adversarial.cases.map((c) => (
                            <tr key={c.case_id} className="hover:bg-slate-900/40">
                              <td className="py-2.5 px-2.5">
                                <p className="font-medium text-slate-200">{c.title}</p>
                                <p className="font-mono-tech text-[10px] text-slate-400">
                                  {c.case_id} · {c.category}
                                </p>
                              </td>
                              <td className="py-2.5 px-2.5 text-slate-300 max-w-xs">
                                {c.invariant_tested}
                              </td>
                              <td className="py-2.5 px-2.5 text-slate-400 max-w-md">
                                {c.observed_outcome}
                              </td>
                              <td
                                className={`py-2.5 px-2.5 text-right font-mono-tech font-semibold ${passTextColor(
                                  c.passed
                                )}`}
                              >
                                {c.passed ? 'PASS' : 'FAIL'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>

              {/* Run Provenance & ORACLE ZERO Digest */}
              <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                  <h3 className="font-display text-sm font-semibold text-slate-100">
                    Validation Run Integrity & ORACLE ZERO Provenance
                  </h3>
                  {onNavigateModule && (
                    <button
                      type="button"
                      onClick={() => onNavigateModule('evidence')}
                      className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
                    >
                      Inspect in Evidence Vault
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono-tech">
                  <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-1">
                    <p className="text-slate-400">SHA-256 Validation Digest</p>
                    <p className="text-cyan-300 break-all">
                      {currentRun.integrity_and_provenance.validation_digest}
                    </p>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-1">
                    <p className="text-slate-400">Evidence & Audit Record Linkage</p>
                    <p className="text-slate-200">
                      Audit: {currentRun.integrity_and_provenance.audit_record_id}
                    </p>
                    <p className="text-slate-200">
                      Oracle Evidence: {currentRun.integrity_and_provenance.oracle_evidence_id} ·
                      Ledger: {currentRun.integrity_and_provenance.oracle_ledger_entry_id}
                    </p>
                    <p
                      className={passTextColor(
                        currentRun.integrity_and_provenance.oracle_integrity_valid
                      )}
                    >
                      Oracle Ledger Verify:{' '}
                      {currentRun.integrity_and_provenance.oracle_integrity_valid
                        ? 'VALID'
                        : 'INVALID'}
                      {' · '}
                      {currentRun.integrity_and_provenance.provenance_category}
                    </p>
                  </div>
                </div>

                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {currentRun.integrity_and_provenance.integrity_disclaimer}
                </p>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
};
