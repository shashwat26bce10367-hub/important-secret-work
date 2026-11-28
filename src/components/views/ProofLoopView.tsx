import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Fingerprint,
  HelpCircle,
  KeyRound,
  Link2,
  Lock,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import type {
  AgentMemoryPersistenceDiagnosticsOut,
  ProofLoopCheckStatus,
  ProofLoopFailedCheckItemOut,
  ProofLoopHealthOut,
  ProofLoopIntegrityIncidentOut,
  ProofLoopIntegrityReportOut,
  ProofLoopStageCheckOut,
  ProofLoopStatisticsOut,
  ProofLoopVerificationRecordOut,
  ProofLoopVerificationStatus,
  RagStatusSnapshotOut,
} from '../../types/api';
import { ProofLoopTrace } from '../../types/nexus';

interface ProofLoopViewProps {
  traces: ProofLoopTrace[];
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  adminAuthenticated: boolean;
  onRequestAdminModal: () => void;
}

type ProofLoopTab = 'feed' | 'integrity' | 'failures' | 'replay';

function statusTone(status: ProofLoopVerificationStatus): string {
  switch (status) {
    case 'VERIFIED':
      return 'text-emerald-300 bg-emerald-500/15 border-emerald-400/40';
    case 'VERIFICATION_FAILED':
      return 'text-rose-300 bg-rose-500/15 border-rose-400/40';
    case 'VERIFICATION_INCOMPLETE':
      return 'text-amber-300 bg-amber-500/15 border-amber-400/40';
    case 'INTEGRITY_ERROR':
      return 'text-fuchsia-300 bg-fuchsia-500/15 border-fuchsia-400/40';
  }
}

function checkTone(status: ProofLoopCheckStatus): string {
  switch (status) {
    case 'PASS':
      return 'text-emerald-300 bg-emerald-500/15 border-emerald-400/40';
    case 'FAIL':
      return 'text-rose-300 bg-rose-500/15 border-rose-400/40';
    case 'NOT_VERIFIED':
      return 'text-amber-300 bg-amber-500/15 border-amber-400/40';
    case 'ERROR':
      return 'text-fuchsia-300 bg-fuchsia-500/15 border-fuchsia-400/40';
    case 'NOT_APPLICABLE':
      return 'text-slate-300 bg-slate-800/70 border-slate-700';
  }
}

function CheckIcon({ status }: { status: ProofLoopCheckStatus }) {
  switch (status) {
    case 'PASS':
      return <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />;
    case 'FAIL':
      return <XCircle className="w-4 h-4 text-rose-400 shrink-0" />;
    case 'ERROR':
      return <ShieldAlert className="w-4 h-4 text-fuchsia-400 shrink-0" />;
    case 'NOT_VERIFIED':
      return <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />;
    case 'NOT_APPLICABLE':
      return <HelpCircle className="w-4 h-4 text-slate-400 shrink-0" />;
  }
}

function formatTs(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export const ProofLoopView: React.FC<ProofLoopViewProps> = ({
  traces,
  apiBaseUrl,
  adminToken,
  backendConnected,
  adminAuthenticated,
  onRequestAdminModal,
}) => {
  const [activeTab, setActiveTab] = useState<ProofLoopTab>('feed');

  // Live PROOFLOOP backend state (loaded strictly when adminAuthenticated)
  const [health, setHealth] = useState<ProofLoopHealthOut | null>(null);
  const [stats, setStats] = useState<ProofLoopStatisticsOut | null>(null);
  const [records, setRecords] = useState<ProofLoopVerificationRecordOut[]>([]);
  const [failedChecks, setFailedChecks] = useState<ProofLoopFailedCheckItemOut[]>([]);
  const [integrityIncidents, setIntegrityIncidents] = useState<
    ProofLoopIntegrityIncidentOut[]
  >([]);
  const [integrityReport, setIntegrityReport] =
    useState<ProofLoopIntegrityReportOut | null>(null);
  const [selectedVerificationId, setSelectedVerificationId] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<
    'ALL' | ProofLoopVerificationStatus
  >('ALL');
  const [loading, setLoading] = useState(false);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [manualRequestId, setManualRequestId] = useState('');
  const [manualBusy, setManualBusy] = useState(false);
  const [actionBanner, setActionBanner] = useState<{
    kind: 'ok' | 'err';
    text: string;
  } | null>(null);

  // Phase C: Memory & RAG verification summary state
  const [memoryDiag, setMemoryDiag] = useState<AgentMemoryPersistenceDiagnosticsOut | null>(
    null
  );
  const [ragStatus, setRagStatus] = useState<RagStatusSnapshotOut | null>(null);

  // Stage animation for selected PROOFLOOP record
  const [recordStageIndex, setRecordStageIndex] = useState<number>(6);
  const [recordReplaying, setRecordReplaying] = useState(false);

  // Legacy cinematic trace replay state (preserved for Trace Replay tab & unauth preview)
  const [selectedTraceId, setSelectedTraceId] = useState<string>(traces[0]?.id ?? '');
  const [activeStage, setActiveStage] = useState<number>(4);
  const [replaying, setReplaying] = useState(false);

  const trace = traces.find((t) => t.id === selectedTraceId) ?? traces[0];

  const loadLiveProofLoop = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated || !adminToken) return;
    setLoading(true);
    try {
      const [h, s, r, f, inc, memRes, ragRes] = await Promise.all([
        trustfabricApi.getProofLoopHealth(apiBaseUrl, adminToken),
        trustfabricApi.getProofLoopStatistics(apiBaseUrl, adminToken),
        trustfabricApi.listProofLoopRecords(apiBaseUrl, adminToken, { limit: 100 }),
        trustfabricApi.listProofLoopFailedChecks(apiBaseUrl, adminToken, 100),
        trustfabricApi.listProofLoopIntegrityIncidents(apiBaseUrl, adminToken, 100),
        trustfabricApi
          .listAgentRuntimeMemories(apiBaseUrl, adminToken, { limit: 10 })
          .catch(() => null),
        trustfabricApi.getRagStatus(apiBaseUrl, adminToken).catch(() => null),
      ]);
      setHealth(h);
      setStats(s);
      setRecords(r.records);
      setFailedChecks(f.failed_checks);
      setIntegrityIncidents(inc.incidents);
      setMemoryDiag(memRes?.diagnostics ?? null);
      setRagStatus(ragRes?.status ?? null);
      setSelectedVerificationId((prev) => {
        if (prev && r.records.some((rec) => rec.verification_id === prev)) {
          return prev;
        }
        return r.records[0]?.verification_id ?? '';
      });
    } catch (err) {
      setActionBanner({
        kind: 'err',
        text:
          err instanceof Error
            ? err.message
            : 'Unable to fetch PROOFLOOP verification telemetry.',
      });
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, adminToken, adminAuthenticated, backendConnected]);

  useEffect(() => {
    if (!backendConnected || !adminAuthenticated || !adminToken) return;
    void loadLiveProofLoop();
    const timer = window.setInterval(() => {
      void loadLiveProofLoop();
    }, 15000);
    return () => window.clearInterval(timer);
  }, [backendConnected, adminAuthenticated, adminToken, loadLiveProofLoop]);

  useEffect(() => {
    if (!replaying) return;
    const timer = window.setInterval(() => {
      setActiveStage((prev) => {
        if (prev >= 4) {
          setReplaying(false);
          return 4;
        }
        return prev + 1;
      });
    }, 520);
    return () => window.clearInterval(timer);
  }, [replaying]);

  useEffect(() => {
    if (!recordReplaying) return;
    const timer = window.setInterval(() => {
      setRecordStageIndex((prev) => {
        if (prev >= 6) {
          setRecordReplaying(false);
          return 6;
        }
        return prev + 1;
      });
    }, 380);
    return () => window.clearInterval(timer);
  }, [recordReplaying]);

  const filteredRecords = useMemo(() => {
    if (statusFilter === 'ALL') return records;
    return records.filter((r) => r.verification_status === statusFilter);
  }, [records, statusFilter]);

  const selectedRecord = useMemo(() => {
    return (
      filteredRecords.find((r) => r.verification_id === selectedVerificationId) ??
      records.find((r) => r.verification_id === selectedVerificationId) ??
      filteredRecords[0] ??
      null
    );
  }, [filteredRecords, records, selectedVerificationId]);

  const selectedStageEntries = useMemo<
    Array<{ key: string; title: string; check: ProofLoopStageCheckOut }>
  >(() => {
    if (!selectedRecord) return [];
    return [
      {
        key: 'identity_verification',
        title: 'Identity Verification (DELEGATE ZERO)',
        check: selectedRecord.identity_verification,
      },
      {
        key: 'credential_verification',
        title: 'Credential Validity & Binding',
        check: selectedRecord.credential_verification,
      },
      {
        key: 'authorization_verification',
        title: 'Authorization & Delegation Scope',
        check: selectedRecord.authorization_verification,
      },
      {
        key: 'data_security_verification',
        title: 'Data Classification & Destination (DATASHADOW)',
        check: selectedRecord.data_security_verification,
      },
      {
        key: 'threat_verification',
        title: 'Threat & Deception Telemetry (PHANTOMNET)',
        check: selectedRecord.threat_verification,
      },
      {
        key: 'decision_consistency',
        title: 'Gateway Decision Consistency (Read-Only)',
        check: selectedRecord.decision_consistency,
      },
      {
        key: 'audit_integrity_verification',
        title: 'Audit Trail & SHA-256 Chain Linkage',
        check: selectedRecord.audit_integrity_verification,
      },
    ];
  }, [selectedRecord]);

  const handleRunIntegrityCheck = async () => {
    if (!adminToken) {
      onRequestAdminModal();
      return;
    }
    setVerifyingChain(true);
    setActionBanner(null);
    try {
      const report = await trustfabricApi.verifyProofLoopIntegrity(
        apiBaseUrl,
        adminToken
      );
      setIntegrityReport(report);
      setActionBanner({
        kind: report.valid ? 'ok' : 'err',
        text: report.valid
          ? `Integrity check passed: ${report.total_records} PROOFLOOP record(s) and Audit hash chain intact.`
          : `Integrity failure detected (${report.incidents_generated} incident(s) recorded). Inspect Integrity Monitor.`,
      });
      await loadLiveProofLoop();
    } catch (err) {
      setActionBanner({
        kind: 'err',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to execute PROOFLOOP integrity verification.',
      });
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleManualVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminToken) {
      onRequestAdminModal();
      return;
    }
    const reqId = manualRequestId.trim();
    if (!reqId) return;
    setManualBusy(true);
    setActionBanner(null);
    try {
      const created = await trustfabricApi.verifyProofLoopTransaction(
        apiBaseUrl,
        {
          request_id: reqId,
          allow_reverify: true,
        },
        adminToken
      );
      setManualRequestId('');
      setSelectedVerificationId(created.verification_id);
      setActionBanner({
        kind: created.verification_status === 'VERIFIED' ? 'ok' : 'err',
        text: `Recorded independent verification ${created.verification_id} for ${created.request_id}: ${created.verification_status}.`,
      });
      await loadLiveProofLoop();
    } catch (err) {
      setActionBanner({
        kind: 'err',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to verify requested transaction.',
      });
    } finally {
      setManualBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Header */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-mono-tech text-cyan-400 uppercase tracking-wider">
              PROOFLOOP · Independent Security Verification & Evidence Engine
            </p>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              Intelligence Without Blind Trust
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Independently verifies DELEGATE ZERO, DATASHADOW, Secure Data Receiver, PHANTOMNET,
              and Audit Service evidence without overriding Security Gateway ALLOW/DENY authority.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {adminAuthenticated ? (
              <>
                <button
                  type="button"
                  onClick={() => void handleRunIntegrityCheck()}
                  disabled={verifyingChain}
                  className="px-3.5 py-2 rounded-xl bg-emerald-500/15 border border-emerald-400/40 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 transition-colors flex items-center gap-2 whitespace-nowrap disabled:opacity-50"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>
                    {verifyingChain ? 'Verifying Chain...' : 'Verify Chain Integrity'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => void loadLiveProofLoop()}
                  disabled={loading}
                  className="px-3.5 py-2 rounded-xl bg-cyan-500/15 border border-cyan-400/40 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors flex items-center gap-2 whitespace-nowrap disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                  <span>Sync Evidence</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={onRequestAdminModal}
                className="px-4 py-2 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/30 transition-colors flex items-center gap-2 whitespace-nowrap"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Unlock PROOFLOOP Admin Console</span>
              </button>
            )}
          </div>
        </div>

        {/* Truthful Persistence & Digest Scope Notice */}
        <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200/90">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>Runtime Evidence Boundary:</strong> Verification records are stored in
              process-local RAM by default (operator-authenticated Firestore REST commits &amp;
              recovery supported; autonomous persistence across restarts is unavailable on Starter
              Tier). SHA-256 evidence digests verify chain integrity only—not permanent storage or
              external event truth.
            </span>
          </div>
          {health && (
            <span className="font-mono-tech text-[11px] text-amber-300 shrink-0">
              RAM: {health.process_local_records} · Operator REST: {health.operator_persisted_records}
            </span>
          )}
        </div>

        {actionBanner && (
          <div
            className={`rounded-xl border px-4 py-2.5 text-xs flex items-center justify-between gap-3 ${
              actionBanner.kind === 'ok'
                ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
            }`}
          >
            <span>{actionBanner.text}</span>
            <button
              type="button"
              onClick={() => setActionBanner(null)}
              className="text-[11px] underline opacity-80 hover:opacity-100"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Admin Auth Gate for Live PROOFLOOP Engine */}
        {!adminAuthenticated ? (
          <div className="obsidian-glass rounded-2xl p-6 border border-cyan-500/30 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3 max-w-2xl">
              <div className="p-2.5 rounded-xl bg-cyan-500/15 border border-cyan-400/30">
                <Lock className="w-5 h-5 text-cyan-300" />
              </div>
              <div>
                <h2 className="font-display text-base font-semibold text-slate-100">
                  Administrator Authorization Required for Live PROOFLOOP Evidence
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  All 8 <span className="font-mono-tech text-cyan-300">/api/v1/proofloop/*</span>{' '}
                  endpoints enforce strict administrator authorization (HTTP 401/403 when
                  unauthenticated). Unlock your admin session to inspect live verification records,
                  run cryptographic chain checks, or trigger independent transaction verifications.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onRequestAdminModal}
              className="px-4 py-2.5 rounded-xl bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors"
            >
              Authenticate Administrator
            </button>
          </div>
        ) : (
          <>
            {/* A. Overview KPI Cards */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                  Total Verifications
                </p>
                <p className="font-mono-tech text-2xl font-semibold text-slate-100 mt-1 tabular-nums">
                  {stats?.total_verifications ?? 0}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">
                  Live {stats?.live_records_count ?? 0} · Demo {stats?.demo_records_count ?? 0}
                </p>
              </div>

              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-emerald-400 uppercase">Verified</p>
                <p className="font-mono-tech text-2xl font-semibold text-emerald-300 mt-1 tabular-nums">
                  {stats?.verified_count ?? 0}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">All controls proven</p>
              </div>

              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-rose-400 uppercase">Failed</p>
                <p className="font-mono-tech text-2xl font-semibold text-rose-300 mt-1 tabular-nums">
                  {stats?.failed_count ?? 0}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">Policy/control mismatch</p>
              </div>

              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-amber-400 uppercase">Incomplete</p>
                <p className="font-mono-tech text-2xl font-semibold text-amber-300 mt-1 tabular-nums">
                  {stats?.incomplete_count ?? 0}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">Missing evidence</p>
              </div>

              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-fuchsia-400 uppercase">
                  Integrity Errors
                </p>
                <p className="font-mono-tech text-2xl font-semibold text-fuchsia-300 mt-1 tabular-nums">
                  {(stats?.integrity_error_count ?? 0) +
                    (stats?.integrity_incidents_count ?? 0)}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">
                  Chain: {health?.chain_status ?? stats?.chain_status ?? 'UNVERIFIED'}
                </p>
              </div>

              <div className="obsidian-glass rounded-xl p-3.5">
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  Success Rate
                </p>
                <p className="font-mono-tech text-2xl font-semibold text-cyan-300 mt-1 tabular-nums">
                  {stats ? `${stats.verification_success_rate}%` : '0%'}
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">
                  v{health?.engine_version ?? 'proofloop-1.0.0'}
                </p>
              </div>
            </div>

            {(memoryDiag || ragStatus) && (
              <div className="obsidian-glass rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span className="font-medium text-slate-200">
                    Memory &amp; RAG Digest Guard
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-4 font-mono-tech text-[11px] text-slate-300 tabular-nums">
                  {memoryDiag && (
                    <span>
                      Memory ({memoryDiag.persistenceScope}): {memoryDiag.activeMemories} active ·{' '}
                      <span
                        className={
                          memoryDiag.quarantinedMemories > 0 ? 'text-rose-300' : 'text-emerald-300'
                        }
                      >
                        {memoryDiag.quarantinedMemories} quarantined
                      </span>
                    </span>
                  )}
                  {ragStatus && (
                    <span>
                      RAG ({ragStatus.embeddingProvider}): {ragStatus.activeDocuments} trusted ·{' '}
                      {ragStatus.outdatedDocuments} outdated ·{' '}
                      <span
                        className={
                          ragStatus.quarantinedDocuments > 0 ? 'text-rose-300' : 'text-emerald-300'
                        }
                      >
                        {ragStatus.quarantinedDocuments} quarantined
                      </span>
                    </span>
                  )}
                </div>
              </div>
            )}

            {/* Sub-Navigation Tabs + Manual Verify Bar */}
            <div className="obsidian-glass rounded-2xl p-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'feed', label: `Live Verification Feed (${records.length})` },
                    {
                      id: 'integrity',
                      label: `Integrity Monitor (${integrityIncidents.length})`,
                    },
                    { id: 'failures', label: `Failure Monitor (${failedChecks.length})` },
                    { id: 'replay', label: 'Cinematic Trace Replay' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                      activeTab === tab.id
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <form onSubmit={handleManualVerify} className="flex items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={manualRequestId}
                    onChange={(e) => setManualRequestId(e.target.value)}
                    placeholder="Verify request_id..."
                    className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700/80 font-mono-tech text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 w-52"
                  />
                </div>
                <button
                  type="submit"
                  disabled={manualBusy || !manualRequestId.trim()}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/40 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-40"
                >
                  {manualBusy ? 'Verifying...' : 'Verify Request'}
                </button>
              </form>
            </div>

            {/* B & C. Live Verification Feed + Verification Details Inspector */}
            {activeTab === 'feed' && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                {/* Left: Live Verification Feed */}
                <div className="lg:col-span-5 obsidian-glass rounded-2xl p-4 flex flex-col gap-3 max-h-[680px]">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
                    <h2 className="text-xs font-medium text-slate-300 uppercase tracking-wider">
                      Verification Ledger
                    </h2>
                    <div className="flex flex-wrap gap-1">
                      {(
                        [
                          'ALL',
                          'VERIFIED',
                          'VERIFICATION_FAILED',
                          'VERIFICATION_INCOMPLETE',
                          'INTEGRITY_ERROR',
                        ] as const
                      ).map((st) => (
                        <button
                          key={st}
                          type="button"
                          onClick={() => setStatusFilter(st)}
                          className={`px-2 py-0.5 rounded text-[10px] font-mono-tech transition-colors ${
                            statusFilter === st
                              ? 'bg-cyan-500/25 text-cyan-200 border border-cyan-400/40'
                              : 'bg-slate-900/70 text-slate-400 border border-slate-800 hover:text-slate-200'
                          }`}
                        >
                          {st === 'ALL'
                            ? 'ALL'
                            : st === 'VERIFIED'
                            ? 'VERIFIED'
                            : st === 'VERIFICATION_FAILED'
                            ? 'FAILED'
                            : st === 'VERIFICATION_INCOMPLETE'
                            ? 'INCOMPLETE'
                            : 'INTEGRITY'}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="overflow-y-auto space-y-2 pr-1">
                    {filteredRecords.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-400 border border-dashed border-slate-800 rounded-xl">
                        No PROOFLOOP verification records match this filter yet. Run a
                        Security Gateway evaluation, Secure Data Receiver export, or Attack
                        Simulation to generate live evidence.
                      </div>
                    ) : (
                      filteredRecords.map((rec) => {
                        const isSelected =
                          selectedRecord?.verification_id === rec.verification_id;
                        return (
                          <button
                            key={rec.verification_id}
                            type="button"
                            onClick={() => {
                              setSelectedVerificationId(rec.verification_id);
                              setRecordStageIndex(6);
                              setRecordReplaying(false);
                            }}
                            className={`w-full text-left p-3.5 rounded-xl border transition-all ${
                              isSelected
                                ? 'bg-cyan-950/45 border-cyan-400/60'
                                : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="font-mono-tech text-xs font-semibold text-slate-100 truncate">
                                  {rec.request_id}
                                </span>
                                {rec.is_demo_data && (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 font-mono-tech text-[9px] text-amber-300 uppercase">
                                    DEMO
                                  </span>
                                )}
                              </div>
                              <span
                                className={`px-2 py-0.5 rounded border font-mono-tech text-[10px] shrink-0 ${statusTone(
                                  rec.verification_status
                                )}`}
                              >
                                {rec.verification_status}
                              </span>
                            </div>

                            <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-300">
                              <span className="truncate">
                                {rec.agent_id} →{' '}
                                <span className="font-mono-tech text-cyan-300">
                                  {rec.action}
                                </span>{' '}
                                {rec.resource_id}
                              </span>
                              <span
                                className={`font-mono-tech text-[10px] font-semibold ${
                                  rec.original_gateway_decision === 'ALLOW'
                                    ? 'text-emerald-400'
                                    : 'text-rose-400'
                                }`}
                              >
                                GW: {rec.original_gateway_decision}
                              </span>
                            </div>

                            <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-400 font-mono-tech">
                              <span>{rec.verification_id}</span>
                              <span>
                                Failed: {rec.failed_checks.length} · Incomplete:{' '}
                                {rec.incomplete_checks.length} ·{' '}
                                {formatTs(rec.verification_timestamp)}
                              </span>
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Right: Verification Details Inspector */}
                <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 tech-grid-bg space-y-4">
                  {!selectedRecord ? (
                    <div className="p-10 text-center text-xs text-slate-400">
                      Select a verification record on the left to inspect all 7 independent
                      verification stages, correlated evidence IDs, and SHA-256 chain digests.
                    </div>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800/80">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono-tech text-xs text-cyan-400">
                              {selectedRecord.verification_id}
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="font-mono-tech text-xs text-slate-300">
                              {selectedRecord.source_channel}
                            </span>
                            {selectedRecord.is_demo_data && (
                              <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 font-mono-tech text-[10px] text-amber-300">
                                DEMO SIMULATION
                              </span>
                            )}
                          </div>
                          <h2 className="font-display text-lg font-semibold text-slate-100 mt-1">
                            {selectedRecord.agent_id} → {selectedRecord.action.toUpperCase()}{' '}
                            {selectedRecord.resource_id}
                          </h2>
                          <p className="font-mono-tech text-[11px] text-slate-400 mt-0.5">
                            Request: {selectedRecord.request_id} · Gateway Decision:{' '}
                            <span
                              className={
                                selectedRecord.original_gateway_decision === 'ALLOW'
                                  ? 'text-emerald-400 font-semibold'
                                  : 'text-rose-400 font-semibold'
                              }
                            >
                              {selectedRecord.original_gateway_decision}
                            </span>{' '}
                            (read-only, never overridden)
                          </p>
                        </div>

                        <div className="flex items-center gap-2">
                          <span
                            className={`px-2.5 py-1 rounded-lg border font-mono-tech text-xs font-semibold ${statusTone(
                              selectedRecord.verification_status
                            )}`}
                          >
                            {selectedRecord.verification_status}
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              setRecordStageIndex(0);
                              setRecordReplaying(true);
                            }}
                            className="px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs text-cyan-200 hover:bg-cyan-500/25 flex items-center gap-1"
                          >
                            <Play className="w-3 h-3" />
                            <span>Replay</span>
                          </button>
                        </div>
                      </div>

                      {/* 7 Independent Verification Checks */}
                      <div className="space-y-2.5">
                        {selectedStageEntries.map((item, idx) => {
                          const unlocked = idx <= recordStageIndex;
                          return (
                            <div
                              key={item.key}
                              onClick={() => {
                                setRecordReplaying(false);
                                setRecordStageIndex(idx);
                              }}
                              className={`p-3.5 rounded-xl border transition-all cursor-pointer ${
                                !unlocked
                                  ? 'bg-slate-950/40 border-slate-800/50 opacity-40'
                                  : idx === recordStageIndex
                                  ? 'bg-slate-900/95 border-cyan-400/60'
                                  : 'bg-slate-900/70 border-slate-800'
                              }`}
                            >
                              <div className="flex items-start justify-between gap-3">
                                <div className="flex items-start gap-2.5 min-w-0">
                                  <div className="mt-0.5">
                                    <CheckIcon status={item.check.status} />
                                  </div>
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-2">
                                      <span className="font-mono-tech text-[11px] text-cyan-400">
                                        0{idx + 1}.
                                      </span>
                                      <span className="font-display text-sm font-semibold text-slate-100">
                                        {item.title}
                                      </span>
                                    </div>
                                    <p className="text-xs text-slate-300 mt-0.5">
                                      {item.check.summary}
                                    </p>
                                    {(item.check.failed_controls.length > 0 ||
                                      item.check.incomplete_controls.length > 0) && (
                                      <div className="flex flex-wrap gap-1.5 mt-1.5">
                                        {item.check.failed_controls.map((c) => (
                                          <span
                                            key={c}
                                            className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-400/40 font-mono-tech text-[10px] text-rose-300"
                                          >
                                            FAIL: {c}
                                          </span>
                                        ))}
                                        {item.check.incomplete_controls.map((c) => (
                                          <span
                                            key={c}
                                            className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 font-mono-tech text-[10px] text-amber-300"
                                          >
                                            UNVERIFIED: {c}
                                          </span>
                                        ))}
                                      </div>
                                    )}
                                  </div>
                                </div>
                                <span
                                  className={`px-2 py-0.5 rounded border font-mono-tech text-[10px] shrink-0 ${checkTone(
                                    item.check.status
                                  )}`}
                                >
                                  {item.check.status}
                                </span>
                              </div>
                            </div>
                          );
                        })}
                      </div>

                      {/* Correlated Evidence References & Cryptographic Chain Digests */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-slate-800/80 text-[11px]">
                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1">
                          <p className="font-mono-tech text-[10px] text-cyan-400 uppercase flex items-center gap-1.5">
                            <Link2 className="w-3.5 h-3.5" />
                            <span>Correlated Evidence References</span>
                          </p>
                          <p className="font-mono-tech text-slate-300">
                            Audit ID:{' '}
                            <span className="text-slate-100">
                              {selectedRecord.evidence_references.audit_record_id ?? 'MISSING'}
                            </span>
                          </p>
                          <p className="font-mono-tech text-slate-300">
                            Data Event:{' '}
                            <span className="text-slate-100">
                              {selectedRecord.evidence_references.data_event_id ?? 'N/A'}
                            </span>
                          </p>
                          <p className="font-mono-tech text-slate-300">
                            Policy / Permission:{' '}
                            <span className="text-slate-100">
                              {selectedRecord.evidence_references.policy_id ?? 'NONE'} /{' '}
                              {selectedRecord.evidence_references.permission_id ?? 'NONE'}
                            </span>
                          </p>
                          <p className="font-mono-tech text-slate-300">
                            PHANTOMNET Signals:{' '}
                            <span className="text-slate-100">
                              {selectedRecord.evidence_references.threat_event_ids.length} event(s),{' '}
                              {selectedRecord.evidence_references.incident_ids.length} incident(s)
                            </span>
                          </p>
                        </div>

                        <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1">
                          <p className="font-mono-tech text-[10px] text-emerald-400 uppercase flex items-center gap-1.5">
                            <Fingerprint className="w-3.5 h-3.5" />
                            <span>Canonical SHA-256 Digest Chain</span>
                          </p>
                          <p className="font-mono-tech text-slate-300 break-all">
                            Digest:{' '}
                            <span className="text-emerald-300">
                              {selectedRecord.evidence_digest}
                            </span>
                          </p>
                          <p className="font-mono-tech text-slate-400 break-all">
                            Prev:{' '}
                            <span>{selectedRecord.previous_evidence_digest}</span>
                          </p>
                          <p className="font-mono-tech text-slate-400">
                            Storage Scope:{' '}
                            <span className="text-amber-300">
                              {selectedRecord.persistence_scope}
                            </span>
                          </p>
                        </div>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* D. Integrity Monitor */}
            {activeTab === 'integrity' && (
              <div className="space-y-4">
                <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1">
                    <p className="text-xs font-mono-tech text-cyan-400 uppercase">
                      Cryptographic Evidence Chain Integrity Monitor
                    </p>
                    <h2 className="font-display text-lg font-semibold text-slate-100">
                      Chain Status:{' '}
                      <span
                        className={
                          (integrityReport?.status ?? health?.chain_status) === 'INTACT'
                            ? 'text-emerald-400'
                            : 'text-fuchsia-400'
                        }
                      >
                        {integrityReport?.status ?? health?.chain_status ?? 'UNVERIFIED'}
                      </span>
                    </h2>
                    <p className="text-xs text-slate-400">
                      Last integrity check:{' '}
                      <span className="font-mono-tech text-slate-200">
                        {formatTs(
                          integrityReport?.checked_at ?? health?.last_integrity_check_at
                        )}
                      </span>
                      {' · '}Audit Chain:{' '}
                      <span
                        className={
                          integrityReport?.audit_chain_valid === false
                            ? 'text-rose-400 font-semibold'
                            : 'text-emerald-400 font-semibold'
                        }
                      >
                        {integrityReport
                          ? integrityReport.audit_chain_valid
                            ? 'INTACT'
                            : `BROKEN AT ${integrityReport.audit_chain_broken_at}`
                          : 'RUN CHECK TO INSPECT'}
                      </span>
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => void handleRunIntegrityCheck()}
                    disabled={verifyingChain}
                    className="px-4 py-2.5 rounded-xl bg-emerald-500/20 border border-emerald-400/40 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/30 flex items-center gap-2 disabled:opacity-50"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    <span>
                      {verifyingChain
                        ? 'Running Deterministic Chain Audit...'
                        : 'Run Full Integrity Verification'}
                    </span>
                  </button>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                      Broken Links
                    </p>
                    <p className="font-mono-tech text-2xl font-semibold text-slate-100 mt-1">
                      {integrityReport?.broken_links.length ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                      Missing Records
                    </p>
                    <p className="font-mono-tech text-2xl font-semibold text-slate-100 mt-1">
                      {integrityReport?.missing_records.length ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                      Modified Records
                    </p>
                    <p className="font-mono-tech text-2xl font-semibold text-slate-100 mt-1">
                      {integrityReport?.modified_records.length ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                      Duplicate IDs
                    </p>
                    <p className="font-mono-tech text-2xl font-semibold text-slate-100 mt-1">
                      {integrityReport?.duplicate_ids.length ?? 0}
                    </p>
                  </div>
                </div>

                <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                  <h3 className="text-xs font-medium text-slate-300 uppercase tracking-wider">
                    Integrity Incident Ledger ({integrityIncidents.length})
                  </h3>
                  {integrityIncidents.length === 0 ? (
                    <div className="p-6 rounded-xl border border-emerald-500/25 bg-emerald-950/15 text-xs text-emerald-300 flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>
                        Zero cryptographic integrity incidents recorded in the active runtime chain.
                      </span>
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {integrityIncidents.map((inc) => (
                        <div
                          key={inc.incident_id}
                          className="p-4 rounded-xl bg-fuchsia-950/25 border border-fuchsia-500/40 space-y-1.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono-tech text-xs font-semibold text-fuchsia-300">
                              {inc.incident_id} · {inc.failure_type}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/40 font-mono-tech text-[10px] text-rose-200">
                              {inc.severity}
                            </span>
                          </div>
                          <p className="text-xs text-slate-200">{inc.detail}</p>
                          <p className="font-mono-tech text-[10px] text-slate-400">
                            Verification: {inc.verification_id ?? 'N/A'} · Request:{' '}
                            {inc.request_id ?? 'N/A'} · Detected: {formatTs(inc.detected_at)}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* E. Failure Monitor */}
            {activeTab === 'failures' && (
              <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-100">
                      Verification Failure &amp; Incomplete Evidence Monitor
                    </h2>
                    <p className="text-xs text-slate-400">
                      Highlights transactions with failed control consistency, missing required
                      evidence, or cryptographic integrity discrepancies.
                    </p>
                  </div>
                </div>

                {failedChecks.length === 0 ? (
                  <div className="p-6 rounded-xl border border-emerald-500/25 bg-emerald-950/15 text-xs text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      No failed or incomplete verification checks detected across all recorded
                      transactions.
                    </span>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {failedChecks.map((item) => (
                      <div
                        key={item.verification_id}
                        className="p-4 rounded-xl bg-slate-900/75 border border-rose-500/30 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono-tech text-xs font-semibold text-slate-100">
                              {item.request_id}
                            </span>
                            <span className="font-mono-tech text-[11px] text-slate-400">
                              ({item.agent_id} → {item.action} {item.resource_id})
                            </span>
                            {item.is_demo_data && (
                              <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 font-mono-tech text-[9px] text-amber-300">
                                DEMO
                              </span>
                            )}
                          </div>
                          <span
                            className={`px-2 py-0.5 rounded border font-mono-tech text-[10px] ${statusTone(
                              item.verification_status
                            )}`}
                          >
                            {item.verification_status}
                          </span>
                        </div>

                        <p className="text-xs text-rose-200">{item.failure_reason}</p>
                        <p className="text-xs text-cyan-200/90">
                          <strong>Recommended Investigation:</strong>{' '}
                          {item.recommended_investigation}
                        </p>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <div className="flex flex-wrap gap-1.5">
                            {item.failed_checks.map((fc) => (
                              <span
                                key={fc}
                                className="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-400/40 font-mono-tech text-[10px] text-rose-300"
                              >
                                {fc}
                              </span>
                            ))}
                            {item.incomplete_checks.map((ic) => (
                              <span
                                key={ic}
                                className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-400/40 font-mono-tech text-[10px] text-amber-300"
                              >
                                {ic}
                              </span>
                            ))}
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedVerificationId(item.verification_id);
                              setActiveTab('feed');
                            }}
                            className="text-xs font-mono-tech text-cyan-300 hover:text-cyan-200 underline"
                          >
                            Inspect {item.verification_id}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {/* Preserved Cinematic Trace Replay Panel (always accessible on Replay tab or unauth preview) */}
        {(activeTab === 'replay' || !adminAuthenticated) && trace && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-4 obsidian-glass rounded-2xl p-4 space-y-2.5">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/80">
                <h2 className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                  Action Trace Replay
                </h2>
                <button
                  type="button"
                  onClick={() => {
                    setActiveStage(0);
                    setReplaying(true);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 flex items-center gap-1"
                >
                  <Play className="w-3 h-3" />
                  <span>{replaying ? 'Replaying...' : 'Replay'}</span>
                </button>
              </div>
              {traces.map((tr) => {
                const selected = tr.id === trace.id;
                return (
                  <button
                    key={tr.id}
                    type="button"
                    onClick={() => {
                      setSelectedTraceId(tr.id);
                      setActiveStage(4);
                      setReplaying(false);
                    }}
                    className={`w-full text-left p-3.5 rounded-xl border transition-all ${
                      selected
                        ? 'bg-cyan-950/50 border-cyan-400/60'
                        : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-100">{tr.agentName}</span>
                      <span
                        className={`font-mono-tech text-[10px] uppercase ${
                          tr.verdict === 'authorized' ? 'text-emerald-400' : 'text-rose-400'
                        }`}
                      >
                        {tr.verdict}
                      </span>
                    </div>
                    <p className="font-mono-tech text-[11px] text-cyan-300/90 mt-1 truncate">
                      {tr.operation}
                    </p>
                    <div className="flex items-center justify-between text-[11px] text-slate-400 mt-2">
                      <span>{tr.timestamp}</span>
                      <span className="font-mono-tech tabular-nums">
                        {tr.totalDurationMs}ms
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="lg:col-span-8 obsidian-glass rounded-2xl p-6 flex flex-col justify-between tech-grid-bg">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
                  <div>
                    <span className="font-mono-tech text-xs text-slate-400">
                      Trace {trace.id} · {trace.agentDid}
                    </span>
                    <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                      {trace.agentName} → {trace.resourceName}
                    </h2>
                  </div>
                  <div className="text-right">
                    <span className="text-[11px] text-slate-400">Total Pipeline Latency</span>
                    <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums">
                      {trace.totalDurationMs} ms
                    </p>
                  </div>
                </div>

                <div className="mt-6 space-y-3">
                  {trace.stages.map((st, idx) => {
                    const unlocked = idx <= activeStage;
                    return (
                      <button
                        key={st.name}
                        type="button"
                        onClick={() => {
                          setReplaying(false);
                          setActiveStage(idx);
                        }}
                        className={`w-full text-left p-4 rounded-xl border transition-all flex items-start justify-between gap-4 ${
                          !unlocked
                            ? 'bg-slate-950/40 border-slate-800/60 opacity-40'
                            : idx === activeStage
                            ? 'bg-slate-900/95 border-cyan-400/70'
                            : 'bg-slate-900/70 border-slate-800'
                        }`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-0.5">
                            {st.passed ? (
                              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                            ) : (
                              <XCircle className="w-4 h-4 text-rose-400" />
                            )}
                          </div>
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono-tech text-xs text-cyan-400">
                                0{idx + 1}.
                              </span>
                              <span className="font-display text-sm font-semibold text-slate-100">
                                {st.name}
                              </span>
                            </div>
                            <p className="text-xs text-slate-400 mt-1">{st.check}</p>
                          </div>
                        </div>

                        <div className="text-right shrink-0">
                          <span className="font-mono-tech text-xs text-slate-200 tabular-nums">
                            {st.durationMs}ms
                          </span>
                          <p className="font-mono-tech text-[11px] text-slate-400 mt-1">
                            {st.artifact}
                          </p>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="mt-6 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 text-emerald-300">
                  <ShieldCheck className="w-4 h-4" />
                  <span>Trace Digest Linkage Preview</span>
                </div>
                <span className="font-mono-tech text-slate-400">
                  Receipt Digest: {trace.receiptHash}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
