import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Database,
  Download,
  FileSearch,
  FileSpreadsheet,
  GitBranch,
  History,
  Info,
  Layers,
  Link2,
  Loader2,
  Lock,
  Network,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import type {
  AuditRecordOut,
  AuditVerifyResponse,
  BehavioralAnomalyOut,
  ConsolidatedTaskForensicRecordOut,
  IntelligenceOverviewOut,
  OracleComplianceReportOut,
  OracleCorrelationGraphOut,
  OracleEvidenceDetailResponse,
  OracleEvidenceRecordOut,
  OracleExportRecordOut,
  OracleForensicInvestigationOut,
  OracleGraphNodeOut,
  OracleGraphNodeType,
  OracleHealthOut,
  OracleIntegrityIncidentOut,
  OracleIntegrityReportOut,
  OracleIntegrityStatus,
  OracleLedgerEntryOut,
  OracleProvenanceCategory,
  OracleSeverityLevel,
  OracleSourceModule,
  OracleStatisticsOut,
  ProofLoopVerificationRecordOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../../types/api';
import { AutonomousAgent, EvidenceRecord, ModuleId } from '../../types/nexus';
import { EvidenceCorrelationGraphPanel } from '../visualizations/EvidenceCorrelationGraphPanel';
import { VirtualList } from '../common/VirtualList';

interface EvidenceVaultViewProps {
  records: EvidenceRecord[];
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  adminAuthenticated?: boolean;
  onRequestAdminModal?: () => void;
  agents?: AutonomousAgent[];
  unifiedEvents?: UnifiedSecurityEventOut[];
  incidents?: ThreatIncidentOut[];
  behavioralAnomalies?: BehavioralAnomalyOut[];
  intelligenceOverview?: IntelligenceOverviewOut | null;
  auditRecords?: AuditRecordOut[];
  onNavigateModule?: (mod: ModuleId) => void;
}

type OracleTab =
  | 'overview'
  | 'ledger'
  | 'explorer'
  | 'graph'
  | 'forensics'
  | 'integrity'
  | 'exports'
  | 'legacy';

const SOURCE_MODULES: OracleSourceModule[] = [
  'SECURITY_GATEWAY',
  'DELEGATE_ZERO',
  'DATASHADOW',
  'SECURE_DATA_RECEIVER',
  'PHANTOMNET',
  'PROOFLOOP',
  'ORACLE_ZERO',
];

const PROVENANCE_CATEGORIES: OracleProvenanceCategory[] = [
  'ORIGINAL_SOURCE_EVIDENCE',
  'LIVE_BACKEND_EVIDENCE',
  'OPERATOR_IMPORTED_EVIDENCE',
  'CORRELATED_EVIDENCE',
  'DERIVED_EVIDENCE',
  'SYNTHETIC_DEMO_EVIDENCE',
  'UNVERIFIED_EVIDENCE',
];

const SEVERITIES: OracleSeverityLevel[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

const GRAPH_COLUMNS: OracleGraphNodeType[] = [
  'AGENT',
  'REQUEST',
  'GATEWAY_DECISION',
  'RESOURCE',
  'THREAT_INCIDENT',
  'PROOFLOOP_VERIFICATION',
  'AUDIT_ENTRY',
  'ORACLE_EVIDENCE',
];

function integrityTone(status: OracleIntegrityStatus): string {
  switch (status) {
    case 'INTACT':
      return 'text-emerald-300 border-emerald-500/40 bg-emerald-950/35';
    case 'TAMPERED':
    case 'BROKEN_CHAIN':
      return 'text-rose-300 border-rose-500/50 bg-rose-950/40';
    case 'MISSING_EVIDENCE':
    case 'INCOMPLETE':
      return 'text-amber-200 border-amber-500/45 bg-amber-950/35';
    default:
      return 'text-slate-300 border-slate-700 bg-slate-900/70';
  }
}

function severityTone(sev: OracleSeverityLevel | string): string {
  switch (sev) {
    case 'CRITICAL':
      return 'text-rose-300';
    case 'HIGH':
      return 'text-amber-300';
    case 'MEDIUM':
      return 'text-cyan-300';
    case 'LOW':
      return 'text-emerald-300';
    default:
      return 'text-slate-400';
  }
}

function nodeStrokeColor(type: OracleGraphNodeType, synthetic: boolean): string {
  if (synthetic) return '#f59e0b';
  switch (type) {
    case 'AGENT':
      return '#22d3ee';
    case 'REQUEST':
      return '#38bdf8';
    case 'GATEWAY_DECISION':
      return '#10b981';
    case 'RESOURCE':
      return '#a78bfa';
    case 'THREAT_INCIDENT':
      return '#fb7185';
    case 'PROOFLOOP_VERIFICATION':
      return '#34d399';
    case 'AUDIT_ENTRY':
      return '#94a3b8';
    case 'ORACLE_EVIDENCE':
      return '#67e8f9';
    default:
      return '#64748b';
  }
}

function triggerFileDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const EvidenceVaultView: React.FC<EvidenceVaultViewProps> = React.memo(({
  records,
  apiBaseUrl,
  adminToken,
  backendConnected,
  adminAuthenticated = false,
  onRequestAdminModal,
  agents = [],
  unifiedEvents = [],
  incidents = [],
  behavioralAnomalies = [],
  intelligenceOverview = null,
  auditRecords = [],
  onNavigateModule,
}) => {
  const [activeTab, setActiveTab] = useState<OracleTab>('overview');
  const [graphMode, setGraphMode] = useState<'cross-module' | 'oracle-lineage'>('cross-module');
  const [proofLoopRecords, setProofLoopRecords] = useState<ProofLoopVerificationRecordOut[]>([]);

  // Legacy AuditService verify + local archive state
  const [selectedLegacyId, setSelectedLegacyId] = useState<string>(records[0]?.id ?? '');
  const [verdictFilter, setVerdictFilter] = useState<'all' | EvidenceRecord['verdict']>('all');
  const [verifyingLegacy, setVerifyingLegacy] = useState(false);
  const [legacyVerifyResult, setLegacyVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [legacyVerifyError, setLegacyVerifyError] = useState<string | null>(null);

  // ORACLE ZERO live data state
  const [loadingOracle, setLoadingOracle] = useState(false);
  const [oracleError, setOracleError] = useState<string | null>(null);
  const [health, setHealth] = useState<OracleHealthOut | null>(null);
  const [stats, setStats] = useState<OracleStatisticsOut | null>(null);
  const [evidenceItems, setEvidenceItems] = useState<OracleEvidenceRecordOut[]>([]);
  const [ledgerEntries, setLedgerEntries] = useState<OracleLedgerEntryOut[]>([]);
  const [ledgerTipHash, setLedgerTipHash] = useState<string>('');
  const [integrityReport, setIntegrityReport] = useState<OracleIntegrityReportOut | null>(null);
  const [integrityIncidents, setIntegrityIncidents] = useState<OracleIntegrityIncidentOut[]>([]);
  const [verifyingLedger, setVerifyingLedger] = useState(false);
  const [exportsList, setExportsList] = useState<OracleExportRecordOut[]>([]);

  // Explorer & Provenance state
  const [searchQuery, setSearchQuery] = useState('');
  const [filterTaskId, setFilterTaskId] = useState('');
  const [filterAgentId, setFilterAgentId] = useState('');
  const [filterEvidenceType, setFilterEvidenceType] = useState('');
  const [filterFromTimestamp, setFilterFromTimestamp] = useState('');
  const [filterToTimestamp, setFilterToTimestamp] = useState('');
  const [filterModule, setFilterModule] = useState<OracleSourceModule | ''>('');
  const [filterSeverity, setFilterSeverity] = useState<OracleSeverityLevel | ''>('');
  const [filterProvenance, setFilterProvenance] = useState<OracleProvenanceCategory | ''>('');
  const [filterDecision, setFilterDecision] = useState<'ALLOW' | 'DENY' | ''>('');
  const [includeSynthetic, setIncludeSynthetic] = useState(true);
  const [searchingEvidence, setSearchingEvidence] = useState(false);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [evidenceDetail, setEvidenceDetail] = useState<OracleEvidenceDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Ledger filter
  const [ledgerModuleFilter, setLedgerModuleFilter] = useState<OracleSourceModule | ''>('');

  // Correlation Graph state
  const [graphData, setGraphData] = useState<OracleCorrelationGraphOut | null>(null);
  const [graphFilterAgent, setGraphFilterAgent] = useState('');
  const [graphFilterRequest, setGraphFilterRequest] = useState('');
  const [loadingGraph, setLoadingGraph] = useState(false);
  const [selectedGraphNode, setSelectedGraphNode] = useState<OracleGraphNodeOut | null>(null);

  // Forensic Explorer state
  const [forensicAgentId, setForensicAgentId] = useState('');
  const [forensicRequestId, setForensicRequestId] = useState('');
  const [forensicResourceId, setForensicResourceId] = useState('');
  const [forensicIncidentId, setForensicIncidentId] = useState('');
  const [forensicVerificationId, setForensicVerificationId] = useState('');
  const [forensicModule, setForensicModule] = useState<OracleSourceModule | ''>('');
  const [forensicDecision, setForensicDecision] = useState<'ALLOW' | 'DENY' | ''>('');
  const [forensicSeverity, setForensicSeverity] = useState<OracleSeverityLevel | ''>('');
  const [forensicTitle, setForensicTitle] = useState('');
  const [runningForensics, setRunningForensics] = useState(false);
  const [investigation, setInvestigation] = useState<OracleForensicInvestigationOut | null>(null);
  const [correlatedTaskId, setCorrelatedTaskId] = useState('');
  const [correlatedFromTs, setCorrelatedFromTs] = useState('');
  const [correlatedToTs, setCorrelatedToTs] = useState('');
  const [runningCorrelated, setRunningCorrelated] = useState(false);
  const [correlatedForensics, setCorrelatedForensics] =
    useState<ConsolidatedTaskForensicRecordOut | null>(null);

  // Export & Compliance Center state
  const [exportFormat, setExportFormat] = useState<'JSON' | 'CSV'>('JSON');
  const [exportIncludeSynthetic, setExportIncludeSynthetic] = useState(true);
  const [exportReason, setExportReason] = useState('Administrator security audit review');
  const [exporting, setExporting] = useState(false);
  const [lastExportMessage, setLastExportMessage] = useState<string | null>(null);
  const [generatingCompliance, setGeneratingCompliance] = useState(false);
  const [complianceReport, setComplianceReport] = useState<OracleComplianceReportOut | null>(null);

  const canQueryOracle = Boolean(adminAuthenticated && adminToken && backendConnected);

  const refreshOracleData = useCallback(async () => {
    if (!canQueryOracle || !adminToken) return;
    setLoadingOracle(true);
    setOracleError(null);
    try {
      const [h, s, evRes, ledRes, intRes, expRes, grRes, plRes] = await Promise.all([
        trustfabricApi.getOracleHealth(apiBaseUrl, adminToken),
        trustfabricApi.getOracleStatistics(apiBaseUrl, adminToken),
        trustfabricApi.listOracleEvidence(apiBaseUrl, adminToken, { limit: 100 }),
        trustfabricApi.listOracleLedger(apiBaseUrl, adminToken, { limit: 100, order: 'desc' }),
        trustfabricApi.getOracleLedgerIntegrity(apiBaseUrl, adminToken),
        trustfabricApi.listOracleExports(apiBaseUrl, adminToken, 50),
        trustfabricApi.getOracleGraph(apiBaseUrl, adminToken, { max_evidence: 40 }),
        trustfabricApi
          .listProofLoopRecords(apiBaseUrl, adminToken, { limit: 40 })
          .catch(() => ({ records: [] as ProofLoopVerificationRecordOut[] })),
      ]);
      setHealth(h);
      setStats(s);
      setEvidenceItems(evRes.items);
      setLedgerEntries(ledRes.entries);
      setLedgerTipHash(ledRes.ledger_tip_hash);
      setIntegrityReport(intRes.report);
      setIntegrityIncidents(intRes.incidents);
      setExportsList(expRes.exports);
      setGraphData(grRes);
      setProofLoopRecords(plRes.records);
      if (evRes.items.length > 0 && !selectedEvidenceId) {
        setSelectedEvidenceId(evRes.items[0].evidence_id);
      }
    } catch (err) {
      setOracleError(
        err instanceof Error ? err.message : 'Failed to load ORACLE ZERO evidence telemetry.'
      );
    } finally {
      setLoadingOracle(false);
    }
  }, [apiBaseUrl, adminToken, canQueryOracle, selectedEvidenceId]);

  useEffect(() => {
    if (canQueryOracle) {
      void refreshOracleData();
    }
  }, [canQueryOracle, refreshOracleData]);

  // Load evidence detail & provenance when selectedEvidenceId changes
  useEffect(() => {
    if (!canQueryOracle || !adminToken || !selectedEvidenceId) {
      setEvidenceDetail(null);
      return;
    }
    let cancelled = false;
    setLoadingDetail(true);
    trustfabricApi
      .getOracleEvidenceDetail(apiBaseUrl, selectedEvidenceId, adminToken)
      .then((res) => {
        if (!cancelled) setEvidenceDetail(res);
      })
      .catch(() => {
        if (!cancelled) setEvidenceDetail(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiBaseUrl, adminToken, canQueryOracle, selectedEvidenceId]);

  const handleSearchEvidence = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!canQueryOracle || !adminToken) return;
    setSearchingEvidence(true);
    setOracleError(null);
    try {
      const res = await trustfabricApi.searchOracleEvidence(apiBaseUrl, adminToken, {
        q: searchQuery.trim() || undefined,
        task_id: filterTaskId.trim() || undefined,
        agent_id: filterAgentId.trim() || undefined,
        evidence_type: filterEvidenceType.trim() || undefined,
        from_timestamp: filterFromTimestamp.trim() || undefined,
        to_timestamp: filterToTimestamp.trim() || undefined,
        source_module: filterModule || undefined,
        severity: filterSeverity || undefined,
        provenance_category: filterProvenance || undefined,
        decision: filterDecision || undefined,
        include_synthetic: includeSynthetic,
        limit: 120,
      });
      setEvidenceItems(res.items);
      setSelectedEvidenceId(res.items[0]?.evidence_id ?? null);
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Evidence search failed.');
    } finally {
      setSearchingEvidence(false);
    }
  };

  const handleRunCorrelatedForensics = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canQueryOracle || !adminToken) return;
    setRunningCorrelated(true);
    setOracleError(null);
    try {
      const res = await trustfabricApi.getOracleCorrelatedForensics(
        apiBaseUrl,
        {
          task_id: correlatedTaskId.trim() || undefined,
          agent_id: forensicAgentId.trim() || undefined,
          from_timestamp: correlatedFromTs.trim() || undefined,
          to_timestamp: correlatedToTs.trim() || undefined,
          severity: forensicSeverity || undefined,
          limit: 100,
        },
        adminToken
      );
      setCorrelatedForensics(res);
    } catch (err) {
      setOracleError(
        err instanceof Error ? err.message : 'Correlated task forensic bundle query failed.'
      );
    } finally {
      setRunningCorrelated(false);
    }
  };

  const handleVerifyOracleLedger = async () => {
    if (!canQueryOracle || !adminToken) {
      onRequestAdminModal?.();
      return;
    }
    setVerifyingLedger(true);
    setOracleError(null);
    try {
      const report = await trustfabricApi.verifyOracleLedger(apiBaseUrl, adminToken);
      setIntegrityReport(report);
      const intRes = await trustfabricApi.getOracleLedgerIntegrity(apiBaseUrl, adminToken);
      setIntegrityIncidents(intRes.incidents);
      const s = await trustfabricApi.getOracleStatistics(apiBaseUrl, adminToken);
      setStats(s);
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Ledger integrity verification failed.');
    } finally {
      setVerifyingLedger(false);
    }
  };

  const handleVerifyLegacyChain = async () => {
    setLegacyVerifyError(null);
    setLegacyVerifyResult(null);
    if (!adminAuthenticated || !adminToken) {
      onRequestAdminModal?.();
      setLegacyVerifyError('Administrator authentication required to verify the SHA-256 audit chain.');
      return;
    }
    if (!backendConnected) {
      setLegacyVerifyError(
        'Live Security Gateway is disconnected; cryptographic audit verification cannot be performed offline.'
      );
      return;
    }
    setVerifyingLegacy(true);
    try {
      const result = await trustfabricApi.verifyAuditChain(apiBaseUrl, adminToken);
      setLegacyVerifyResult(result);
    } catch (err) {
      setLegacyVerifyError(
        err instanceof Error
          ? err.message
          : 'Failed to verify SHA-256 audit chain against Security Gateway.'
      );
    } finally {
      setVerifyingLegacy(false);
    }
  };

  const handleRefreshGraph = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!canQueryOracle || !adminToken) return;
    setLoadingGraph(true);
    setOracleError(null);
    try {
      const gr = await trustfabricApi.getOracleGraph(apiBaseUrl, adminToken, {
        agent_id: graphFilterAgent.trim() || undefined,
        request_id: graphFilterRequest.trim() || undefined,
        max_evidence: 45,
      });
      setGraphData(gr);
      setSelectedGraphNode(gr.nodes[0] ?? null);
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Failed to load correlation graph.');
    } finally {
      setLoadingGraph(false);
    }
  };

  const handleRunForensics = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canQueryOracle || !adminToken) return;
    setRunningForensics(true);
    setOracleError(null);
    try {
      const res = await trustfabricApi.investigateOracleForensics(
        apiBaseUrl,
        {
          agent_id: forensicAgentId.trim() || null,
          request_id: forensicRequestId.trim() || null,
          resource_id: forensicResourceId.trim() || null,
          incident_id: forensicIncidentId.trim() || null,
          verification_id: forensicVerificationId.trim() || null,
          source_module: forensicModule || null,
          decision: forensicDecision || null,
          severity: forensicSeverity || null,
          title: forensicTitle.trim() || null,
        },
        adminToken
      );
      setInvestigation(res);
      const s = await trustfabricApi.getOracleStatistics(apiBaseUrl, adminToken);
      setStats(s);
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Forensic investigation failed.');
    } finally {
      setRunningForensics(false);
    }
  };

  const handleExportEvidence = async (override?: {
    format?: 'JSON' | 'CSV';
    investigationId?: string;
  }) => {
    if (!canQueryOracle || !adminToken) return;
    const fmt = override?.format ?? exportFormat;
    setExporting(true);
    setLastExportMessage(null);
    setOracleError(null);
    try {
      const res = await trustfabricApi.exportOracleEvidence(
        apiBaseUrl,
        {
          format: fmt,
          investigation_id: override?.investigationId ?? null,
          include_synthetic_demo: exportIncludeSynthetic,
          reason: exportReason.trim() || 'Authorized administrator evidence export',
        },
        adminToken
      );
      if (fmt === 'CSV' && res.csv_content !== null) {
        triggerFileDownload(
          res.csv_content,
          `${res.export_record.report_id.toLowerCase()}.csv`,
          'text/csv;charset=utf-8'
        );
      } else {
        triggerFileDownload(
          JSON.stringify(res.report_payload, null, 2),
          `${res.export_record.report_id.toLowerCase()}.json`,
          'application/json'
        );
      }
      setLastExportMessage(
        `Export ${res.export_record.export_id} (${fmt}, ${res.export_record.evidence_count} items) downloaded and logged as audit ${res.export_record.audit_record_id} / evidence ${res.export_record.oracle_evidence_id ?? 'N/A'}.`
      );
      await refreshOracleData();
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Evidence export failed.');
    } finally {
      setExporting(false);
    }
  };

  const handleGenerateCompliance = async () => {
    if (!canQueryOracle || !adminToken) return;
    setGeneratingCompliance(true);
    setOracleError(null);
    try {
      const rep = await trustfabricApi.generateOracleComplianceReport(
        apiBaseUrl,
        { include_synthetic_demo: exportIncludeSynthetic },
        adminToken
      );
      setComplianceReport(rep);
    } catch (err) {
      setOracleError(err instanceof Error ? err.message : 'Failed to generate compliance summary.');
    } finally {
      setGeneratingCompliance(false);
    }
  };

  // Filtered ledger
  const visibleLedger = useMemo(() => {
    if (!ledgerModuleFilter) return ledgerEntries;
    return ledgerEntries.filter((e) => e.source_module === ledgerModuleFilter);
  }, [ledgerEntries, ledgerModuleFilter]);

  // Deterministic layered layout for interactive correlation graph
  const graphLayout = useMemo(() => {
    if (!graphData || graphData.nodes.length === 0) {
      return { width: 960, height: 340, positions: new Map<string, { x: number; y: number }>() };
    }
    const grouped = new Map<OracleGraphNodeType, OracleGraphNodeOut[]>();
    for (const col of GRAPH_COLUMNS) grouped.set(col, []);
    for (const n of graphData.nodes) {
      const list = grouped.get(n.node_type) ?? [];
      list.push(n);
      grouped.set(n.node_type, list);
    }
    const activeCols = GRAPH_COLUMNS.filter((c) => (grouped.get(c)?.length ?? 0) > 0);
    const colSpacing = 170;
    const rowSpacing = 62;
    const maxRows = Math.max(
      1,
      ...activeCols.map((c) => Math.min(grouped.get(c)?.length ?? 0, 12))
    );
    const width = Math.max(880, activeCols.length * colSpacing + 100);
    const height = Math.max(360, maxRows * rowSpacing + 100);
    const positions = new Map<string, { x: number; y: number }>();

    activeCols.forEach((col, colIdx) => {
      const list = (grouped.get(col) ?? []).slice(0, 12);
      const x = 90 + colIdx * colSpacing;
      const startY = (height - (list.length - 1) * rowSpacing) / 2;
      list.forEach((node, rowIdx) => {
        positions.set(node.id, { x, y: startY + rowIdx * rowSpacing });
      });
    });

    return { width, height, positions };
  }, [graphData]);

  // Legacy archive filtering
  const filteredLegacy =
    verdictFilter === 'all' ? records : records.filter((r) => r.verdict === verdictFilter);
  const activeLegacy = records.find((r) => r.id === selectedLegacyId) ?? filteredLegacy[0];

  const ledgerStatus: OracleIntegrityStatus =
    integrityReport?.status ?? stats?.ledger_status ?? 'NOT_VERIFIED';

  const tabs: Array<{ id: OracleTab; label: string; icon: React.ReactNode }> = [
    { id: 'overview', label: 'Evidence Overview', icon: <Layers className="w-3.5 h-3.5" /> },
    { id: 'ledger', label: 'Audit Ledger', icon: <Database className="w-3.5 h-3.5" /> },
    { id: 'explorer', label: 'Evidence & Provenance', icon: <FileSearch className="w-3.5 h-3.5" /> },
    { id: 'graph', label: 'Correlation Graph', icon: <Network className="w-3.5 h-3.5" /> },
    { id: 'forensics', label: 'Forensic Explorer', icon: <GitBranch className="w-3.5 h-3.5" /> },
    { id: 'integrity', label: 'Integrity Monitor', icon: <ShieldCheck className="w-3.5 h-3.5" /> },
    { id: 'exports', label: 'Export & Compliance', icon: <ClipboardCheck className="w-3.5 h-3.5" /> },
    { id: 'legacy', label: 'Audit Archive', icon: <History className="w-3.5 h-3.5" /> },
  ];

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-4">
        {/* Top Header */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-xs font-mono-tech text-cyan-400 uppercase tracking-wider">
                ORACLE ZERO · Enterprise Audit, Evidence Vault &amp; Forensic Intelligence
              </p>
              <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
                Intelligence Without Blind Trust
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {canQueryOracle && (
                <>
                  <button
                    type="button"
                    onClick={() => void refreshOracleData()}
                    disabled={loadingOracle}
                    className="px-3 py-2 rounded-xl bg-slate-900/80 border border-slate-700 text-xs font-medium text-slate-200 hover:border-cyan-400/50 disabled:opacity-40 transition-colors flex items-center gap-1.5"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loadingOracle ? 'animate-spin' : ''}`} />
                    <span>Refresh</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleVerifyOracleLedger()}
                    disabled={verifyingLedger}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500/15 border border-cyan-400/45 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40 transition-colors flex items-center gap-1.5"
                  >
                    {verifyingLedger ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5" />
                    )}
                    <span>{verifyingLedger ? 'Verifying Ledger...' : 'Verify ORACLE Ledger'}</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => void handleVerifyLegacyChain()}
                disabled={!adminAuthenticated || verifyingLegacy}
                className="px-3.5 py-2 rounded-xl bg-emerald-500/15 border border-emerald-400/40 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40 transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                {verifyingLegacy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Link2 className="w-3.5 h-3.5" />
                )}
                <span>{verifyingLegacy ? 'Verifying Chain...' : 'Verify Audit Chain'}</span>
              </button>
            </div>
          </div>

          {/* Section H: Honest Runtime Evidence Boundary Banner (always visible) */}
          <div className="p-3.5 rounded-xl bg-slate-950/75 border border-amber-500/35 text-xs text-slate-300 flex items-start gap-2.5">
            <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p className="font-mono-tech text-[11px] uppercase tracking-wider text-amber-300">
                Runtime Evidence Boundary · Starter Tier Honesty Disclosure
              </p>
              <p className="text-slate-300 leading-relaxed">
                Autonomous server-side durable persistence is unavailable in this AI Studio Starter Tier runtime.
                Evidence defaults to <span className="font-mono-tech text-cyan-300">PROCESS_LOCAL_RAM</span> and does not survive autonomous server restarts unless explicitly committed via{' '}
                <span className="font-mono-tech text-emerald-300">OPERATOR_FIRESTORE_REST</span>.
                SHA-256 digests provide internal tamper-evidence only — not external cryptographic timestamping, legal admissibility, or compliance certification. Firestore rules have not been deployed or live Emulator-tested.
              </p>
            </div>
          </div>

          {legacyVerifyResult && (
            <div
              className={`p-3 rounded-xl border text-xs flex flex-wrap items-start justify-between gap-3 ${
                legacyVerifyResult.valid
                  ? 'bg-emerald-950/35 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/50 text-rose-200'
              }`}
            >
              <div className="flex items-start gap-2">
                {legacyVerifyResult.valid ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                )}
                <p className="font-mono-tech">
                  AuditService Chain: {legacyVerifyResult.status ?? (legacyVerifyResult.valid ? 'INTACT' : 'BROKEN')} ·{' '}
                  {legacyVerifyResult.count} records checked
                </p>
              </div>
              <span className="font-mono-tech text-[11px] opacity-85">
                {legacyVerifyResult.verified_at ?? new Date().toISOString()}
              </span>
            </div>
          )}

          {(legacyVerifyError || oracleError) && (
            <div className="p-3 rounded-xl border bg-amber-950/35 border-amber-500/40 text-amber-200 text-xs flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{oracleError ?? legacyVerifyError}</span>
            </div>
          )}
        </div>

        {/* Strict Administrator Auth Gate */}
        {!adminAuthenticated ? (
          <div className="obsidian-glass rounded-2xl p-10 border border-cyan-500/30 flex flex-col items-center justify-center text-center space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-cyan-500/10 border border-cyan-400/40 flex items-center justify-center text-cyan-300">
              <Lock className="w-6 h-6" />
            </div>
            <div className="max-w-lg space-y-1.5">
              <h2 className="font-display text-lg font-semibold text-slate-100">
                Administrator Authentication Required
              </h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                ORACLE ZERO evidence indexing, forensic investigation, correlation graphs, ledger verification,
                and controlled exports (<code className="font-mono-tech text-cyan-300">/api/v1/oracle/*</code> and{' '}
                <code className="font-mono-tech text-cyan-300">/api/v1/audit/*</code>) are strictly restricted to
                verified TRUSTFABRIC administrators.
              </p>
            </div>
            {onRequestAdminModal && (
              <button
                type="button"
                onClick={onRequestAdminModal}
                className="px-4 py-2 rounded-xl bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors"
              >
                Unlock Admin Session
              </button>
            )}
          </div>
        ) : (
          <>
            {/* Navigation Tabs */}
            <div className="obsidian-glass rounded-2xl p-2 flex flex-wrap items-center gap-1.5">
              {tabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-3 py-2 rounded-xl text-xs font-medium flex items-center gap-1.5 transition-colors ${
                    activeTab === tab.id
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/40'
                      : 'text-slate-400 hover:text-slate-100 border border-transparent hover:bg-slate-900/60'
                  }`}
                >
                  {tab.icon}
                  <span>{tab.label}</span>
                </button>
              ))}
            </div>

            {/* TAB 1: EVIDENCE OVERVIEW */}
            {activeTab === 'overview' && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Indexed Evidence</p>
                    <p className="font-display text-2xl font-semibold text-cyan-300 mt-1">
                      {stats?.total_indexed_evidence ?? 0}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-1">
                      Live: {stats?.live_evidence_count ?? 0} · Synth: {stats?.synthetic_demo_count ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Ledger Entries</p>
                    <p className="font-display text-2xl font-semibold text-slate-100 mt-1">
                      {stats?.total_ledger_entries ?? 0}
                    </p>
                    <p className="text-[11px] font-mono-tech text-slate-400 mt-1 truncate">
                      {ledgerStatus}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Verified</p>
                    <p className="font-display text-2xl font-semibold text-emerald-300 mt-1">
                      {stats?.verified_evidence_count ?? 0}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-1">
                      Unverified: {stats?.unverified_evidence_count ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Integrity Incidents</p>
                    <p
                      className={`font-display text-2xl font-semibold mt-1 ${
                        (stats?.integrity_incidents_count ?? 0) > 0
                          ? 'text-rose-400'
                          : 'text-emerald-300'
                      }`}
                    >
                      {stats?.integrity_incidents_count ?? 0}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-1">
                      Flagged: {stats?.flagged_or_corrupted_count ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Investigations</p>
                    <p className="font-display text-2xl font-semibold text-slate-100 mt-1">
                      {stats?.investigations_count ?? 0}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-1">Forensic queries</p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Controlled Exports</p>
                    <p className="font-display text-2xl font-semibold text-slate-100 mt-1">
                      {stats?.exports_count ?? 0}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-1">Audit-logged</p>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                  {/* By Source Module */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                    <h2 className="font-display text-sm font-semibold text-slate-100 flex items-center gap-2">
                      <Activity className="w-4 h-4 text-cyan-400" />
                      <span>Evidence by Source Module</span>
                    </h2>
                    <div className="space-y-2">
                      {SOURCE_MODULES.map((mod) => {
                        const count = stats?.by_source_module[mod] ?? 0;
                        const total = Math.max(1, stats?.total_indexed_evidence ?? 1);
                        const pct = Math.round((count / total) * 100);
                        return (
                          <div key={mod} className="space-y-1">
                            <div className="flex justify-between text-xs font-mono-tech">
                              <span className="text-slate-300">{mod}</span>
                              <span className="text-cyan-300">{count}</span>
                            </div>
                            <div className="h-1.5 rounded-full bg-slate-900 overflow-hidden">
                              <div
                                className="h-full bg-cyan-400/75"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Provenance & Retention */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Provenance &amp; Retention Classification
                    </h2>
                    <div className="space-y-2 text-xs">
                      <p className="font-mono-tech text-[11px] text-slate-400 uppercase">
                        Provenance Categories
                      </p>
                      {PROVENANCE_CATEGORIES.map((cat) => (
                        <div key={cat} className="flex justify-between font-mono-tech">
                          <span
                            className={
                              cat === 'SYNTHETIC_DEMO_EVIDENCE'
                                ? 'text-amber-300'
                                : 'text-slate-300'
                            }
                          >
                            {cat}
                          </span>
                          <span className="text-slate-100">
                            {stats?.by_provenance_category[cat] ?? 0}
                          </span>
                        </div>
                      ))}
                    </div>
                    <div className="pt-3 border-t border-slate-800 space-y-2 text-xs">
                      <p className="font-mono-tech text-[11px] text-slate-400 uppercase">
                        Retention Tiers
                      </p>
                      {(
                        [
                          'STANDARD_AUDIT',
                          'REGULATED_SECURITY',
                          'FORENSIC_CRITICAL',
                          'DEMO_EPHEMERAL',
                        ] as const
                      ).map((ret) => (
                        <div key={ret} className="flex justify-between font-mono-tech">
                          <span className="text-slate-300">{ret}</span>
                          <span className="text-slate-100">
                            {stats?.by_retention_classification[ret] ?? 0}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Persistence Scope & Engine Health */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-3 text-xs">
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Persistence Scope &amp; Engine Health
                    </h2>
                    <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2 font-mono-tech">
                      <div className="flex justify-between">
                        <span className="text-slate-400">Engine Status</span>
                        <span
                          className={
                            health?.status === 'OPERATIONAL'
                              ? 'text-emerald-300'
                              : 'text-rose-300'
                          }
                        >
                          {health?.status ?? 'LOADING'}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">PROCESS_LOCAL_RAM</span>
                        <span className="text-amber-300">
                          {stats?.by_persistence_scope.PROCESS_LOCAL_RAM ?? 0}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">OPERATOR_FIRESTORE_REST</span>
                        <span className="text-emerald-300">
                          {stats?.by_persistence_scope.OPERATOR_FIRESTORE_REST ?? 0}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Autonomous Durable</span>
                        <span className="text-amber-300">false (Starter Tier)</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Memory &amp; RAG Evidence (Loaded)</span>
                        <span className="text-cyan-300 tabular-nums">
                          {
                            evidenceItems.filter(
                              (e) =>
                                /AGENT_MEMORY|RAG_|PHASE_C|TOOL_/i.test(e.evidence_type) ||
                                /memory|rag|citation|quarantine/i.test(e.summary)
                            ).length
                          }
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Last Integrity Check</span>
                        <span className="text-slate-200 truncate max-w-[140px]">
                          {stats?.last_integrity_check_at
                            ? new Date(stats.last_integrity_check_at).toLocaleTimeString()
                            : 'NOT_VERIFIED'}
                        </span>
                      </div>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      ORACLE ZERO observes and correlates evidence without modifying Security Gateway
                      decisions, DELEGATE ZERO permissions, or PROOFLOOP verdicts.
                    </p>
                  </div>
                </div>
              </div>
            )}

            {/* TAB 2: AUDIT LEDGER */}
            {activeTab === 'ledger' && (
              <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-100">
                      Sequential Hash-Chained Audit Ledger
                    </h2>
                    <p className="text-xs font-mono-tech text-slate-400 mt-0.5">
                      Tip Hash:{' '}
                      <span className="text-cyan-300">
                        {ledgerTipHash ? `${ledgerTipHash.slice(0, 28)}...` : 'GENESIS'}
                      </span>{' '}
                      · Status: <span className="text-slate-200">{ledgerStatus}</span>
                    </p>
                  </div>
                  <select
                    aria-label="Filter ledger by source module"
                    value={ledgerModuleFilter}
                    onChange={(e) =>
                      setLedgerModuleFilter(e.target.value as OracleSourceModule | '')
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                  >
                    <option value="">All Source Modules</option>
                    {SOURCE_MODULES.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-[11px] font-mono-tech text-slate-400 uppercase">
                        <th className="py-2 pr-3">Seq</th>
                        <th className="py-2 pr-3">Recorded</th>
                        <th className="py-2 pr-3">Module</th>
                        <th className="py-2 pr-3">Event Type</th>
                        <th className="py-2 pr-3">Evidence ID</th>
                        <th className="py-2 pr-3">Prev Hash</th>
                        <th className="py-2 pr-3">Current Hash</th>
                        <th className="py-2">Scope / Tag</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono-tech text-[11px]">
                      {visibleLedger.length === 0 ? (
                        <tr>
                          <td colSpan={8} className="py-8 text-center text-slate-400">
                            No ORACLE ZERO ledger entries recorded yet in this session.
                          </td>
                        </tr>
                      ) : (
                        visibleLedger.map((entry) => (
                          <tr
                            key={entry.ledger_entry_id}
                            className="hover:bg-slate-900/50 cursor-pointer"
                            onClick={() => {
                              setSelectedEvidenceId(entry.evidence_id);
                              setActiveTab('explorer');
                            }}
                          >
                            <td className="py-2.5 pr-3 text-cyan-300">#{entry.sequence_number}</td>
                            <td className="py-2.5 pr-3 text-slate-400 whitespace-nowrap">
                              {new Date(entry.recorded_timestamp).toLocaleTimeString()}
                            </td>
                            <td className="py-2.5 pr-3 text-slate-200">{entry.source_module}</td>
                            <td className="py-2.5 pr-3 text-slate-300">{entry.event_type}</td>
                            <td className="py-2.5 pr-3 text-cyan-300 underline decoration-cyan-500/40">
                              {entry.evidence_id}
                            </td>
                            <td className="py-2.5 pr-3 text-slate-400">
                              {entry.previous_ledger_hash.slice(0, 12)}…
                            </td>
                            <td className="py-2.5 pr-3 text-emerald-300">
                              {entry.current_ledger_hash.slice(0, 12)}…
                            </td>
                            <td className="py-2.5 space-x-1.5 whitespace-nowrap">
                              <span className="text-slate-400">
                                {entry.persistence_scope === 'OPERATOR_FIRESTORE_REST'
                                  ? 'FIRESTORE_REST'
                                  : 'RAM'}
                              </span>
                              {entry.is_synthetic_demo && (
                                <span className="text-amber-300 font-semibold">[SYNTH]</span>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* TAB 3: EVIDENCE EXPLORER & PROVENANCE */}
            {activeTab === 'explorer' && (
              <div className="space-y-4">
                <form
                  onSubmit={(e) => void handleSearchEvidence(e)}
                  className="obsidian-glass rounded-2xl p-4 grid grid-cols-1 md:grid-cols-6 gap-2.5 items-center"
                >
                  <div className="md:col-span-2 relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search evidence ID, request, agent, summary..."
                      className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500"
                    />
                  </div>
                  <select
                    aria-label="Filter by source module"
                    value={filterModule}
                    onChange={(e) => setFilterModule(e.target.value as OracleSourceModule | '')}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                  >
                    <option value="">All Modules</option>
                    {SOURCE_MODULES.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter by severity"
                    value={filterSeverity}
                    onChange={(e) => setFilterSeverity(e.target.value as OracleSeverityLevel | '')}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                  >
                    <option value="">All Severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter by provenance category"
                    value={filterProvenance}
                    onChange={(e) =>
                      setFilterProvenance(e.target.value as OracleProvenanceCategory | '')
                    }
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                  >
                    <option value="">All Provenance</option>
                    {PROVENANCE_CATEGORIES.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                  <div className="flex items-center gap-2">
                    <select
                      aria-label="Filter by decision"
                      value={filterDecision}
                      onChange={(e) =>
                        setFilterDecision(e.target.value as 'ALLOW' | 'DENY' | '')
                      }
                      className="flex-1 px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                    >
                      <option value="">Decision</option>
                      <option value="ALLOW">ALLOW</option>
                      <option value="DENY">DENY</option>
                    </select>
                    <button
                      type="submit"
                      disabled={searchingEvidence}
                      className="px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors"
                    >
                      {searchingEvidence ? '...' : 'Filter'}
                    </button>
                  </div>
                  <div className="md:col-span-6 grid grid-cols-1 sm:grid-cols-5 gap-2">
                    <input
                      type="text"
                      value={filterTaskId}
                      onChange={(e) => setFilterTaskId(e.target.value)}
                      placeholder="Task ID (e.g. TSK-...)"
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech placeholder:text-slate-500"
                    />
                    <input
                      type="text"
                      value={filterAgentId}
                      onChange={(e) => setFilterAgentId(e.target.value)}
                      placeholder="Agent ID (e.g. AGT-...)"
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech placeholder:text-slate-500"
                    />
                    <input
                      type="text"
                      value={filterEvidenceType}
                      onChange={(e) => setFilterEvidenceType(e.target.value)}
                      placeholder="Evidence Type"
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech placeholder:text-slate-500"
                    />
                    <input
                      type="text"
                      value={filterFromTimestamp}
                      onChange={(e) => setFilterFromTimestamp(e.target.value)}
                      placeholder="From ISO timestamp"
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech placeholder:text-slate-500"
                    />
                    <input
                      type="text"
                      value={filterToTimestamp}
                      onChange={(e) => setFilterToTimestamp(e.target.value)}
                      placeholder="To ISO timestamp"
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech placeholder:text-slate-500"
                    />
                  </div>
                  <div className="md:col-span-6 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={includeSynthetic}
                        onChange={(e) => setIncludeSynthetic(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-950"
                      />
                      <span>Include SYNTHETIC_DEMO_EVIDENCE records (explicitly tagged)</span>
                    </label>
                    <div className="flex items-center gap-1.5 font-mono-tech text-[11px]">
                      <button
                        type="button"
                        onClick={() => {
                          setSearchQuery('memory');
                        }}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-cyan-300 hover:border-cyan-400/50"
                      >
                        Preset: Memory
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setSearchQuery('RAG');
                        }}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-violet-300 hover:border-violet-400/50"
                      >
                        Preset: RAG
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setSearchQuery('');
                          setFilterTaskId('');
                          setFilterAgentId('');
                          setFilterEvidenceType('');
                          setFilterFromTimestamp('');
                          setFilterToTimestamp('');
                          setFilterModule('');
                          setFilterSeverity('');
                          setFilterProvenance('');
                          setFilterDecision('');
                        }}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 hover:border-slate-500"
                      >
                        Reset
                      </button>
                    </div>
                  </div>
                </form>

                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  {/* Left Evidence List */}
                  <div className="lg:col-span-5 obsidian-glass rounded-2xl p-4">
                    {evidenceItems.length === 0 ? (
                      <p className="text-xs text-slate-400 text-center py-8">
                        No matching ORACLE ZERO evidence records found.
                      </p>
                    ) : (
                      <VirtualList
                        items={evidenceItems}
                        itemHeight={116}
                        containerHeight={540}
                        maxHeightClassName="max-h-[540px] overflow-y-auto"
                        threshold={30}
                        className="space-y-2 pr-1"
                        ariaLabel="ORACLE evidence records"
                        getKey={(item) => item.evidence_id}
                        renderItem={(item) => {
                          const isSelected = selectedEvidenceId === item.evidence_id;
                          return (
                            <button
                              type="button"
                              onClick={() => setSelectedEvidenceId(item.evidence_id)}
                              className={`w-full text-left p-3 rounded-xl border transition-colors ${
                                isSelected
                                  ? 'bg-slate-900/95 border-cyan-400/70'
                                  : 'bg-slate-900/50 border-slate-800 hover:border-slate-600'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2 text-[11px] font-mono-tech">
                                <span className="text-cyan-300">{item.evidence_id}</span>
                                <span className={severityTone(item.severity)}>{item.severity}</span>
                              </div>
                              <p className="font-display text-xs font-semibold text-slate-100 mt-1">
                                {item.evidence_type} · {item.source_module}
                              </p>
                              <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">
                                {item.summary}
                              </p>
                              <div className="flex flex-wrap items-center gap-2 mt-1.5 text-[10px] font-mono-tech text-slate-400">
                                <span>{item.integrity_status}</span>
                                <span>·</span>
                                <span>{item.provenance_category}</span>
                                {item.is_synthetic_demo && (
                                  <span className="text-amber-300 font-semibold">SYNTHETIC DEMO</span>
                                )}
                              </div>
                            </button>
                          );
                        }}
                      />
                    )}
                  </div>

                  {/* Right Inspector & Provenance Lineage */}
                  <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 space-y-4">
                    {loadingDetail ? (
                      <div className="flex items-center justify-center py-16 text-xs text-slate-400 gap-2">
                        <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
                        <span>Loading evidence digest &amp; provenance lineage...</span>
                      </div>
                    ) : evidenceDetail ? (
                      <>
                        <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800">
                          <div>
                            <div className="flex flex-wrap items-center gap-2 text-xs font-mono-tech">
                              <span className="text-cyan-300">
                                {evidenceDetail.evidence.evidence_id}
                              </span>
                              <span className="text-slate-500">·</span>
                              <span className="text-slate-300">
                                {evidenceDetail.evidence.source_module}
                              </span>
                              {evidenceDetail.evidence.is_synthetic_demo && (
                                <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px]">
                                  SYNTHETIC DEMO
                                </span>
                              )}
                            </div>
                            <h3 className="font-display text-lg font-semibold text-slate-100 mt-1">
                              {evidenceDetail.evidence.evidence_type}
                            </h3>
                          </div>
                          <span
                            className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono-tech ${integrityTone(
                              evidenceDetail.digest_verification.status
                            )}`}
                          >
                            Digest: {evidenceDetail.digest_verification.status}
                          </span>
                        </div>

                        <p className="text-xs text-slate-300 leading-relaxed">
                          {evidenceDetail.evidence.summary}
                        </p>

                        {/* Digest & Linkage */}
                        <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2 text-[11px] font-mono-tech">
                          <div className="grid grid-cols-3 gap-2">
                            <span className="text-slate-400">Source Record</span>
                            <span className="col-span-2 text-slate-200 break-all">
                              {evidenceDetail.evidence.source_record_id}
                            </span>
                          </div>
                          <div className="grid grid-cols-3 gap-2">
                            <span className="text-slate-400">Request / Agent</span>
                            <span className="col-span-2 text-slate-200">
                              {evidenceDetail.evidence.request_id ?? 'N/A'} ·{' '}
                              {evidenceDetail.evidence.agent_id ?? 'N/A'}
                            </span>
                          </div>
                          <div className="grid grid-cols-3 gap-2">
                            <span className="text-slate-400">Evidence SHA-256</span>
                            <span className="col-span-2 text-cyan-300 break-all">
                              {evidenceDetail.evidence.evidence_digest}
                            </span>
                          </div>
                          <div className="grid grid-cols-3 gap-2">
                            <span className="text-slate-400">Retention / Scope</span>
                            <span className="col-span-2 text-slate-200">
                              {evidenceDetail.evidence.retention_classification} ·{' '}
                              {evidenceDetail.evidence.persistence_scope}
                            </span>
                          </div>
                        </div>

                        {/* Provenance Lineage Panel */}
                        {evidenceDetail.provenance && (
                          <div className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 space-y-3 text-xs">
                            <div className="flex items-center justify-between">
                              <span className="font-display font-semibold text-slate-100">
                                Evidence Provenance Lineage
                              </span>
                              <span
                                className={`font-mono-tech text-[11px] ${
                                  evidenceDetail.provenance.provenance_valid
                                    ? 'text-emerald-300'
                                    : 'text-rose-300'
                                }`}
                              >
                                {evidenceDetail.provenance.provenance_valid
                                  ? 'PROVENANCE VALID'
                                  : 'PROVENANCE ISSUES DETECTED'}
                              </span>
                            </div>

                            <div className="grid grid-cols-2 gap-2 font-mono-tech text-[11px]">
                              <div>
                                <span className="text-slate-400 block">Category</span>
                                <span className="text-slate-200">
                                  {evidenceDetail.provenance.provenance_category}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-400 block">PROOFLOOP Status</span>
                                <span className="text-cyan-300">
                                  {evidenceDetail.provenance.proofloop_status}{' '}
                                  {evidenceDetail.provenance.proofloop_verification_id
                                    ? `(${evidenceDetail.provenance.proofloop_verification_id})`
                                    : ''}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-400 block">Source Record Exists</span>
                                <span
                                  className={
                                    evidenceDetail.provenance.source_record_exists
                                      ? 'text-emerald-300'
                                      : 'text-rose-300'
                                  }
                                >
                                  {String(evidenceDetail.provenance.source_record_exists)}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-400 block">Ledger Sequence</span>
                                <span className="text-slate-200">
                                  {evidenceDetail.provenance.ledger_sequence_number !== null
                                    ? `#${evidenceDetail.provenance.ledger_sequence_number}`
                                    : 'UNINDEXED'}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-400 block">Audit Record</span>
                                <span className="text-slate-200">
                                  {evidenceDetail.provenance.audit_record_id ?? 'NONE'}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-400 block">Exports Logged</span>
                                <span className="text-slate-200">
                                  {evidenceDetail.provenance.export_ids.length}
                                </span>
                              </div>
                            </div>

                            {evidenceDetail.provenance.provenance_issues.length > 0 && (
                              <div className="p-2.5 rounded-lg bg-rose-950/40 border border-rose-500/40 text-rose-200 text-[11px] space-y-1">
                                {evidenceDetail.provenance.provenance_issues.map((iss, idx) => (
                                  <p key={idx}>• {iss}</p>
                                ))}
                              </div>
                            )}

                            {evidenceDetail.provenance.associated_security_checks.length > 0 && (
                              <div className="space-y-1">
                                <p className="font-mono-tech text-[10px] uppercase text-slate-400">
                                  Associated Security Checks
                                </p>
                                <div className="space-y-1">
                                  {evidenceDetail.provenance.associated_security_checks.map(
                                    (chk, i) => (
                                      <div
                                        key={i}
                                        className="flex justify-between font-mono-tech text-[11px] text-slate-300 bg-slate-900/70 px-2.5 py-1.5 rounded"
                                      >
                                        <span>
                                          {chk.module} · {chk.check_name}
                                        </span>
                                        <span className="text-cyan-300">{chk.outcome}</span>
                                      </div>
                                    )
                                  )}
                                </div>
                              </div>
                            )}
                          </div>
                        )}

                        {/* Sanitized Metadata */}
                        <div>
                          <p className="text-[11px] font-mono-tech uppercase text-slate-400 mb-1.5">
                            Sanitized Metadata (Secrets &amp; Raw Payloads Excluded)
                          </p>
                          <pre className="p-3 rounded-xl bg-[#04060A] border border-slate-800 font-mono-tech text-[11px] text-slate-200 overflow-x-auto max-h-44">
                            {JSON.stringify(evidenceDetail.evidence.metadata, null, 2)}
                          </pre>
                        </div>
                      </>
                    ) : (
                      <p className="text-xs text-slate-400 text-center py-12">
                        Select an evidence record on the left to inspect its SHA-256 digest and
                        provenance lineage.
                      </p>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 4: INTERACTIVE EVIDENCE CORRELATION GRAPH */}
            {activeTab === 'graph' && (
              <div className="space-y-4">
                <div className="obsidian-glass rounded-2xl p-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center p-1 rounded-lg bg-slate-950/85 border border-slate-800 text-xs">
                    <button
                      type="button"
                      onClick={() => setGraphMode('cross-module')}
                      className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                        graphMode === 'cross-module'
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Cross-Module Correlation (8 Entities)
                    </button>
                    <button
                      type="button"
                      onClick={() => setGraphMode('oracle-lineage')}
                      className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                        graphMode === 'oracle-lineage'
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      ORACLE ZERO Lineage Graph
                    </button>
                  </div>
                  <span className="text-[11px] font-mono-tech text-slate-400">
                    Read-only graph derived strictly from verified backend IDs
                  </span>
                </div>

                {graphMode === 'cross-module' ? (
                  <EvidenceCorrelationGraphPanel
                    agents={agents}
                    unifiedEvents={unifiedEvents}
                    incidents={incidents}
                    proofLoopRecords={proofLoopRecords}
                    oracleEvidence={evidenceItems}
                    auditRecords={auditRecords}
                    intelligenceOverview={intelligenceOverview}
                    behavioralAnomalies={behavioralAnomalies}
                    onNavigateModule={onNavigateModule}
                  />
                ) : (
                  <>
                <form
                  onSubmit={(e) => void handleRefreshGraph(e)}
                  className="obsidian-glass rounded-2xl p-4 flex flex-wrap items-center gap-3"
                >
                  <input
                    type="text"
                    value={graphFilterAgent}
                    onChange={(e) => setGraphFilterAgent(e.target.value)}
                    placeholder="Filter Agent ID (e.g. AGT-001)"
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                  />
                  <input
                    type="text"
                    value={graphFilterRequest}
                    onChange={(e) => setGraphFilterRequest(e.target.value)}
                    placeholder="Filter Request ID"
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                  />
                  <button
                    type="submit"
                    disabled={loadingGraph}
                    className="px-3.5 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400"
                  >
                    {loadingGraph ? 'Building Graph...' : 'Update Graph'}
                  </button>
                  <span className="text-xs font-mono-tech text-slate-400 ml-auto">
                    Nodes: {graphData?.total_nodes ?? 0} · Edges: {graphData?.total_edges ?? 0} ·
                    Synthetic: {graphData?.synthetic_node_count ?? 0}
                  </span>
                </form>

                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  <div className="lg:col-span-8 obsidian-glass rounded-2xl p-4 overflow-x-auto">
                    {!graphData || graphData.nodes.length === 0 ? (
                      <p className="text-xs text-slate-400 text-center py-16">
                        No correlated records available yet. Execute a Gateway or Attack Simulation
                        request to populate real evidence relationships.
                      </p>
                    ) : (
                      <svg
                        width={graphLayout.width}
                        height={graphLayout.height}
                        className="bg-[#050811] rounded-xl border border-slate-800/80"
                        role="img"
                        aria-label="ORACLE ZERO Evidence Correlation Graph"
                      >
                        {graphData.edges.map((edge) => {
                          const src = graphLayout.positions.get(edge.source);
                          const dst = graphLayout.positions.get(edge.target);
                          if (!src || !dst) return null;
                          return (
                            <line
                              key={edge.id}
                              x1={src.x}
                              y1={src.y}
                              x2={dst.x}
                              y2={dst.y}
                              stroke={edge.verified ? '#22d3ee55' : '#f59e0b55'}
                              strokeWidth={1.5}
                            />
                          );
                        })}
                        {graphData.nodes.map((node) => {
                          const pos = graphLayout.positions.get(node.id);
                          if (!pos) return null;
                          const isSelected = selectedGraphNode?.id === node.id;
                          const stroke = nodeStrokeColor(node.node_type, node.is_synthetic_demo);
                          return (
                            <g
                              key={node.id}
                              transform={`translate(${pos.x}, ${pos.y})`}
                              className="cursor-pointer"
                              onClick={() => setSelectedGraphNode(node)}
                            >
                              <rect
                                x={-68}
                                y={-20}
                                width={136}
                                height={40}
                                rx={8}
                                fill={isSelected ? '#0f172a' : '#090d16'}
                                stroke={stroke}
                                strokeWidth={isSelected ? 2.2 : 1.2}
                              />
                              <text
                                x={0}
                                y={-4}
                                textAnchor="middle"
                                fill="#e2e8f0"
                                fontSize={9.5}
                                fontFamily="monospace"
                              >
                                {node.label.slice(0, 18)}
                              </text>
                              <text
                                x={0}
                                y={11}
                                textAnchor="middle"
                                fill={node.is_synthetic_demo ? '#fbbf24' : '#94a3b8'}
                                fontSize={8}
                                fontFamily="monospace"
                              >
                                {node.is_synthetic_demo
                                  ? 'SYNTHETIC DEMO'
                                  : node.node_type.slice(0, 18)}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                    )}
                  </div>

                  {/* Selected Node Inspector */}
                  <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 space-y-3 text-xs">
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Node Inspector
                    </h3>
                    {selectedGraphNode ? (
                      <div className="space-y-2.5 font-mono-tech text-[11px]">
                        <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5">
                          <p className="text-cyan-300 font-semibold">{selectedGraphNode.label}</p>
                          <p className="text-slate-400">{selectedGraphNode.subtitle}</p>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Type</span>
                          <span className="text-slate-200">{selectedGraphNode.node_type}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Source Module</span>
                          <span className="text-slate-200">{selectedGraphNode.source_module}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Record ID</span>
                          <span className="text-cyan-300">{selectedGraphNode.record_id}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Status</span>
                          <span className="text-slate-200">{selectedGraphNode.status}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Synthetic Demo</span>
                          <span
                            className={
                              selectedGraphNode.is_synthetic_demo
                                ? 'text-amber-300'
                                : 'text-emerald-300'
                            }
                          >
                            {String(selectedGraphNode.is_synthetic_demo)}
                          </span>
                        </div>
                        {selectedGraphNode.evidence_id && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedEvidenceId(selectedGraphNode.evidence_id);
                              setActiveTab('explorer');
                            }}
                            className="w-full mt-2 px-3 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/40 text-cyan-200 hover:bg-cyan-500/30"
                          >
                            Inspect Evidence {selectedGraphNode.evidence_id}
                          </button>
                        )}
                      </div>
                    ) : (
                      <p className="text-slate-400">
                        Click any node in the correlation graph to inspect its underlying record and
                        evidence linkage.
                      </p>
                    )}
                  </div>
                </div>
                  </>
                )}
              </div>
            )}

            {/* TAB 5: FORENSIC EXPLORER */}
            {activeTab === 'forensics' && (
              <div className="space-y-4">
                <form
                  onSubmit={(e) => void handleRunForensics(e)}
                  className="obsidian-glass rounded-2xl p-5 space-y-3"
                >
                  <h2 className="font-display text-sm font-semibold text-slate-100">
                    Multi-Dimensional Forensic Reconstruction
                  </h2>
                  <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
                    <input
                      type="text"
                      value={forensicAgentId}
                      onChange={(e) => setForensicAgentId(e.target.value)}
                      placeholder="Agent ID (e.g. AGT-001)"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={forensicRequestId}
                      onChange={(e) => setForensicRequestId(e.target.value)}
                      placeholder="Request ID"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={forensicResourceId}
                      onChange={(e) => setForensicResourceId(e.target.value)}
                      placeholder="Resource ID"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={forensicIncidentId}
                      onChange={(e) => setForensicIncidentId(e.target.value)}
                      placeholder="Incident ID"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={forensicVerificationId}
                      onChange={(e) => setForensicVerificationId(e.target.value)}
                      placeholder="Verification ID"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <select
                      aria-label="Forensic source module"
                      value={forensicModule}
                      onChange={(e) =>
                        setForensicModule(e.target.value as OracleSourceModule | '')
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                    >
                      <option value="">Any Module</option>
                      {SOURCE_MODULES.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Forensic decision"
                      value={forensicDecision}
                      onChange={(e) =>
                        setForensicDecision(e.target.value as 'ALLOW' | 'DENY' | '')
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                    >
                      <option value="">Any Decision</option>
                      <option value="ALLOW">ALLOW</option>
                      <option value="DENY">DENY</option>
                    </select>
                    <select
                      aria-label="Forensic severity"
                      value={forensicSeverity}
                      onChange={(e) =>
                        setForensicSeverity(e.target.value as OracleSeverityLevel | '')
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono-tech"
                    >
                      <option value="">Any Severity</option>
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      value={forensicTitle}
                      onChange={(e) => setForensicTitle(e.target.value)}
                      placeholder="Investigation Title (optional)"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={runningForensics}
                      className="px-4 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400"
                    >
                      {runningForensics ? 'Reconstructing...' : 'Run Investigation'}
                    </button>
                  </div>
                </form>

                {investigation && (
                  <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                    <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800">
                      <div>
                        <p className="font-mono-tech text-[11px] text-cyan-300">
                          {investigation.investigation_id} · Created by {investigation.created_by}
                        </p>
                        <h3 className="font-display text-lg font-semibold text-slate-100">
                          {investigation.title}
                        </h3>
                        <p className="text-xs text-slate-400 mt-1">{investigation.notes}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          void handleExportEvidence({
                            format: 'JSON',
                            investigationId: investigation.investigation_id,
                          })
                        }
                        className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-100 flex items-center gap-1.5"
                      >
                        <Download className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Export Investigation JSON</span>
                      </button>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-6 gap-2.5 text-xs font-mono-tech">
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">Evidence</span>
                        <span className="text-cyan-300 text-sm">
                          {investigation.matched_evidence_ids.length}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">Requests</span>
                        <span className="text-slate-100 text-sm">
                          {investigation.matched_request_ids.length}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">Agents</span>
                        <span className="text-slate-100 text-sm">
                          {investigation.matched_agent_ids.length}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">Incidents</span>
                        <span className="text-rose-300 text-sm">
                          {investigation.matched_incident_ids.length}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">PROOFLOOP</span>
                        <span className="text-emerald-300 text-sm">
                          {investigation.matched_verification_ids.length}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800">
                        <span className="text-slate-400 block text-[10px]">Ledger</span>
                        <span className="text-slate-200 text-sm">
                          {investigation.integrity_summary.ledger_status}
                        </span>
                      </div>
                    </div>

                    {/* Explicit Missing Relationships */}
                    {investigation.missing_relationships.length > 0 && (
                      <div className="p-3.5 rounded-xl bg-amber-950/25 border border-amber-500/35 space-y-1.5 text-xs">
                        <p className="font-mono-tech text-[11px] uppercase text-amber-300">
                          Explicitly Unrecorded / Unavailable Relationships (Never Fabricated)
                        </p>
                        {investigation.missing_relationships.map((gap, idx) => (
                          <p key={idx} className="text-amber-100/90 font-mono-tech text-[11px]">
                            [{gap.status}] {gap.stage}: {gap.reason}
                          </p>
                        ))}
                      </div>
                    )}

                    {/* Chronological Timeline */}
                    <div className="space-y-2">
                      <h4 className="text-xs font-mono-tech uppercase text-slate-400">
                        Reconstructed Chronological Timeline ({investigation.timeline.length} steps)
                      </h4>
                      <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1">
                        {investigation.timeline.map((step) => (
                          <div
                            key={`${step.step_index}-${step.record_id ?? step.stage}`}
                            className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 flex flex-wrap items-start justify-between gap-2 text-xs"
                          >
                            <div className="space-y-0.5">
                              <div className="flex items-center gap-2 font-mono-tech text-[11px]">
                                <span className="text-cyan-400">#{step.step_index}</span>
                                <span className="text-slate-200 font-semibold">{step.stage}</span>
                                <span className="text-slate-500">·</span>
                                <span className="text-slate-400">{step.source_module}</span>
                                {step.is_synthetic_demo && (
                                  <span className="text-amber-300">[SYNTH]</span>
                                )}
                              </div>
                              <p className="text-slate-300">{step.summary}</p>
                            </div>
                            <div className="text-right font-mono-tech text-[11px]">
                              <span
                                className={
                                  step.status === 'VERIFIED'
                                    ? 'text-emerald-300'
                                    : step.status === 'FAILED'
                                    ? 'text-rose-300'
                                    : step.status === 'UNKNOWN' || step.status === 'NOT_AVAILABLE'
                                    ? 'text-amber-300'
                                    : 'text-cyan-300'
                                }
                              >
                                {step.status}
                              </span>
                              <p className="text-slate-500 text-[10px]">
                                {step.timestamp ?? 'NO_TIMESTAMP'}
                              </p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {/* Phase D: Consolidated Task & Cross-Module Forensic Correlation */}
                <form
                  onSubmit={(e) => void handleRunCorrelatedForensics(e)}
                  className="obsidian-glass rounded-2xl p-5 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Consolidated Task &amp; Multi-Agent Forensic Correlation
                    </h2>
                    <span className="font-mono-tech text-[11px] text-cyan-300">
                      /api/v1/oracle/forensics/correlated
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                    <input
                      type="text"
                      value={correlatedTaskId}
                      onChange={(e) => setCorrelatedTaskId(e.target.value)}
                      placeholder="Task ID (e.g. TSK-...)"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={correlatedFromTs}
                      onChange={(e) => setCorrelatedFromTs(e.target.value)}
                      placeholder="From ISO timestamp"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <input
                      type="text"
                      value={correlatedToTs}
                      onChange={(e) => setCorrelatedToTs(e.target.value)}
                      placeholder="To ISO timestamp"
                      className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                    />
                    <button
                      type="submit"
                      disabled={runningCorrelated}
                      className="px-4 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-emerald-100 text-xs font-semibold hover:bg-emerald-500/30 disabled:opacity-45"
                    >
                      {runningCorrelated ? 'Correlating...' : 'Correlate Task Evidence'}
                    </button>
                  </div>

                  {correlatedForensics && (
                    <div className="pt-2 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 text-xs font-mono-tech tabular-nums">
                        <span className="text-slate-200">
                          Total Correlated: {correlatedForensics.summary.totalCorrelatedRecords}
                        </span>
                        <span
                          className={
                            correlatedForensics.chainVerification.oracleChainValid &&
                            correlatedForensics.chainVerification.auditChainValid
                              ? 'text-emerald-300'
                              : 'text-rose-300'
                          }
                        >
                          ORACLE: {correlatedForensics.chainVerification.oracleLedgerStatus} · AuditChain:{' '}
                          {correlatedForensics.chainVerification.auditChainValid ? 'VALID' : 'BROKEN'}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 text-[11px] font-mono-tech tabular-nums">
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          ORACLE Ev: {correlatedForensics.summary.oracleEvidenceCount}
                        </div>
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          Audit: {correlatedForensics.summary.auditRecordCount}
                        </div>
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          A2A: {correlatedForensics.summary.a2aMessageCount}
                        </div>
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          Tools: {correlatedForensics.summary.toolExecutionCount} (Appr:{' '}
                          {correlatedForensics.summary.toolApprovalCount})
                        </div>
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          RAG/Mem: {correlatedForensics.summary.ragRetrievalCount}/
                          {correlatedForensics.summary.memoryAccessCount}
                        </div>
                        <div className="p-2 rounded bg-slate-950/75 border border-slate-800">
                          PROOFLOOP: {correlatedForensics.summary.proofLoopRecordCount}
                        </div>
                      </div>
                    </div>
                  )}
                </form>
              </div>
            )}

            {/* TAB 6: INTEGRITY MONITOR */}
            {activeTab === 'integrity' && (
              <div className="space-y-4">
                <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h2 className="font-display text-base font-semibold text-slate-100">
                        Cryptographic Integrity &amp; Tamper-Detection Monitor
                      </h2>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Recomputes every evidence SHA-256 digest, sequential ledger hash link,
                        sequence continuity, source provenance, and downstream AuditService &amp;
                        PROOFLOOP chains without silently repairing historical records.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleVerifyOracleLedger()}
                      disabled={verifyingLedger}
                      className="px-4 py-2 rounded-xl bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-40 flex items-center gap-1.5"
                    >
                      {verifyingLedger ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <ShieldCheck className="w-3.5 h-3.5" />
                      )}
                      <span>Run Full Ledger Verification</span>
                    </button>
                  </div>

                  {integrityReport && (
                    <div
                      className={`p-4 rounded-xl border space-y-3 text-xs ${integrityTone(
                        integrityReport.status
                      )}`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono-tech">
                        <span className="font-semibold text-sm">
                          Integrity Status: {integrityReport.status}
                        </span>
                        <span>Checked: {integrityReport.checked_at}</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono-tech text-[11px]">
                        <div>Records Checked: {integrityReport.records_checked}</div>
                        <div>Tampered Evidence: {integrityReport.tampered_evidence.length}</div>
                        <div>Modified Ledger: {integrityReport.modified_ledger_entries.length}</div>
                        <div>Broken Links: {integrityReport.broken_links.length}</div>
                        <div>Missing Sequences: {integrityReport.missing_sequences.length}</div>
                        <div>Duplicate Entries: {integrityReport.duplicate_entries.length}</div>
                        <div>
                          Missing Sources: {integrityReport.missing_source_references.length}
                        </div>
                        <div>
                          Audit / ProofLoop:{' '}
                          {integrityReport.audit_chain_valid ? 'OK' : 'BROKEN'} /{' '}
                          {integrityReport.proofloop_chain_valid ? 'OK' : 'BROKEN'}
                        </div>
                      </div>
                      <p className="text-[11px] opacity-90">{integrityReport.integrity_disclaimer}</p>
                    </div>
                  )}
                </div>

                <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold text-slate-100 flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-rose-400" />
                    <span>Recorded Integrity Incidents ({integrityIncidents.length})</span>
                  </h3>
                  {integrityIncidents.length === 0 ? (
                    <p className="text-xs text-emerald-300 font-mono-tech py-4">
                      Zero integrity incidents recorded in active session.
                    </p>
                  ) : (
                    <div className="space-y-2 max-h-80 overflow-y-auto">
                      {integrityIncidents.map((inc) => (
                        <div
                          key={inc.incident_id}
                          className="p-3 rounded-xl bg-rose-950/25 border border-rose-500/35 text-xs space-y-1"
                        >
                          <div className="flex justify-between font-mono-tech text-[11px]">
                            <span className="text-rose-300 font-semibold">
                              {inc.incident_id} · {inc.failure_type} ({inc.severity})
                            </span>
                            <span className="text-slate-400">{inc.detected_at}</span>
                          </div>
                          <p className="text-slate-200">{inc.detail}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 7: EXPORT & COMPLIANCE CENTER */}
            {activeTab === 'exports' && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {/* Controlled Evidence Export */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                    <h2 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
                      <FileSpreadsheet className="w-4 h-4 text-cyan-400" />
                      <span>Controlled Evidence Export (Audit-Logged)</span>
                    </h2>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Exports exclude raw credentials, secrets, private keys, and confidential
                      payloads. Every export generates its own AuditService record and sequential
                      ORACLE ZERO ledger entry.
                    </p>
                    <div className="space-y-2.5 text-xs">
                      <div className="flex items-center gap-2">
                        <select
                          aria-label="Export format"
                          value={exportFormat}
                          onChange={(e) => setExportFormat(e.target.value as 'JSON' | 'CSV')}
                          className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 font-mono-tech"
                        >
                          <option value="JSON">JSON Evidence Bundle</option>
                          <option value="CSV">CSV Tabular Summary</option>
                        </select>
                        <input
                          type="text"
                          value={exportReason}
                          onChange={(e) => setExportReason(e.target.value)}
                          placeholder="Export justification"
                          className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                        />
                      </div>
                      <label className="flex items-center gap-2 text-slate-400">
                        <input
                          type="checkbox"
                          checked={exportIncludeSynthetic}
                          onChange={(e) => setExportIncludeSynthetic(e.target.checked)}
                        />
                        <span>Include synthetic demo evidence (flagged in report warnings)</span>
                      </label>
                      <button
                        type="button"
                        onClick={() => void handleExportEvidence()}
                        disabled={exporting}
                        className="px-4 py-2 rounded-xl bg-cyan-500 text-slate-950 font-semibold hover:bg-cyan-400 disabled:opacity-40 flex items-center gap-1.5"
                      >
                        {exporting ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        <span>Generate &amp; Download {exportFormat} Export</span>
                      </button>
                      {lastExportMessage && (
                        <p className="p-2.5 rounded-lg bg-emerald-950/35 border border-emerald-500/40 text-emerald-200 font-mono-tech text-[11px]">
                          {lastExportMessage}
                        </p>
                      )}
                    </div>
                  </div>

                  {/* Internal Compliance Evidence Summary */}
                  <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                    <h2 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
                      <ClipboardCheck className="w-4 h-4 text-emerald-400" />
                      <span>Internal Compliance Evidence Summary</span>
                    </h2>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Compiles internal evidence coverage across 7 security governance domains.
                      Explicitly NOT an ISO 27001, SOC 2, or GDPR certification.
                    </p>
                    <button
                      type="button"
                      onClick={() => void handleGenerateCompliance()}
                      disabled={generatingCompliance}
                      className="px-4 py-2 rounded-xl bg-emerald-500/20 border border-emerald-400/45 text-emerald-200 text-xs font-semibold hover:bg-emerald-500/30 disabled:opacity-40"
                    >
                      {generatingCompliance
                        ? 'Compiling 7 Governance Domains...'
                        : 'Generate Internal Security Summary'}
                    </button>
                  </div>
                </div>

                {complianceReport && (
                  <div className="obsidian-glass rounded-2xl p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                      <div>
                        <p className="font-mono-tech text-[11px] text-cyan-300">
                          {complianceReport.report_id} · {complianceReport.report_type}
                        </p>
                        <h3 className="font-display text-base font-semibold text-slate-100">
                          7-Domain Security Governance Evidence Summary
                        </h3>
                      </div>
                      <span className="font-mono-tech text-xs text-slate-300">
                        Integrity: {complianceReport.overall_integrity_status} · Evaluated:{' '}
                        {complianceReport.total_evidence_evaluated}
                      </span>
                    </div>
                    <p className="p-3 rounded-xl bg-amber-950/25 border border-amber-500/35 text-[11px] text-amber-200">
                      {complianceReport.certification_disclaimer}
                    </p>
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                      {complianceReport.domains.map((dom) => (
                        <div
                          key={dom.domain_id}
                          className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800 space-y-1.5 text-xs"
                        >
                          <div className="flex justify-between gap-2 font-mono-tech text-[10px]">
                            <span className="text-slate-400">{dom.domain_id}</span>
                            <span
                              className={
                                dom.status === 'SUFFICIENT_EVIDENCE'
                                  ? 'text-emerald-300'
                                  : dom.status === 'ATTENTION_REQUIRED'
                                  ? 'text-rose-300'
                                  : 'text-amber-300'
                              }
                            >
                              {dom.status}
                            </span>
                          </div>
                          <p className="font-display font-semibold text-slate-100">{dom.title}</p>
                          <p className="text-[11px] text-slate-300">{dom.summary}</p>
                          <p className="font-mono-tech text-[10px] text-slate-400">
                            Evidence: {dom.evidence_count} · Verified: {dom.verified_count} ·
                            Flagged: {dom.failed_or_flagged_count}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Export Audit History */}
                <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold text-slate-100">
                    Export Audit History ({exportsList.length})
                  </h3>
                  {exportsList.length === 0 ? (
                    <p className="text-xs text-slate-400">
                      No controlled evidence exports recorded yet in this session.
                    </p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs font-mono-tech">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] text-slate-400 uppercase">
                            <th className="py-2 pr-3">Export ID</th>
                            <th className="py-2 pr-3">Format</th>
                            <th className="py-2 pr-3">Actor</th>
                            <th className="py-2 pr-3">Items</th>
                            <th className="py-2 pr-3">Audit ID</th>
                            <th className="py-2 pr-3">ORACLE Evidence</th>
                            <th className="py-2">Digest</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-[11px]">
                          {exportsList.map((exp) => (
                            <tr key={exp.export_id}>
                              <td className="py-2 pr-3 text-cyan-300">{exp.export_id}</td>
                              <td className="py-2 pr-3 text-slate-200">{exp.format}</td>
                              <td className="py-2 pr-3 text-slate-300">{exp.generated_by}</td>
                              <td className="py-2 pr-3 text-slate-200">{exp.evidence_count}</td>
                              <td className="py-2 pr-3 text-slate-300">{exp.audit_record_id}</td>
                              <td className="py-2 pr-3 text-emerald-300">
                                {exp.oracle_evidence_id ?? 'N/A'}
                              </td>
                              <td className="py-2 text-slate-400">
                                {exp.export_digest.slice(0, 14)}…
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 8: PRESERVED LEGACY AUDIT ARCHIVE */}
            {activeTab === 'legacy' && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <div className="lg:col-span-5 obsidian-glass rounded-2xl p-4 flex flex-col">
                  <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                    <span className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                      <FileSearch className="w-4 h-4 text-cyan-400" />
                      <span>AuditService Archive ({records.length})</span>
                    </span>
                    <div className="flex items-center gap-1">
                      {(['all', 'authorized', 'blocked', 'contained'] as const).map((f) => (
                        <button
                          key={f}
                          type="button"
                          onClick={() => setVerdictFilter(f)}
                          className={`px-2 py-1 rounded text-[11px] capitalize transition-colors ${
                            verdictFilter === f
                              ? 'bg-cyan-500/20 text-cyan-200'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {f}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="mt-3">
                    <VirtualList
                      items={filteredLegacy}
                      itemHeight={96}
                      containerHeight={520}
                      maxHeightClassName="max-h-[520px] overflow-y-auto"
                      threshold={30}
                      className="space-y-2.5 pr-1"
                      ariaLabel="Audit archive records"
                      getKey={(rec) => rec.id}
                      renderItem={(rec) => {
                        const isSelected = activeLegacy?.id === rec.id;
                        return (
                          <button
                            type="button"
                            onClick={() => setSelectedLegacyId(rec.id)}
                            className={`w-full text-left p-3.5 rounded-xl border transition-all ${
                              isSelected
                                ? 'bg-slate-900/95 border-cyan-400/70'
                                : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <span className="font-mono-tech text-cyan-300">{rec.id}</span>
                              <span
                                className={`font-mono-tech text-[10px] uppercase ${
                                  rec.verdict === 'authorized'
                                    ? 'text-emerald-400'
                                    : rec.verdict === 'contained'
                                    ? 'text-rose-400'
                                    : 'text-amber-300'
                                }`}
                              >
                                {rec.verdict}
                              </span>
                            </div>
                            <p className="font-display text-sm font-semibold text-slate-100 mt-1">
                              {rec.eventType}
                            </p>
                            <div className="flex items-center gap-2 text-[11px] text-slate-400 mt-1">
                              <span>{rec.agentName}</span>
                              <span aria-hidden="true">·</span>
                              <span className="truncate">{rec.timestamp}</span>
                            </div>
                          </button>
                        );
                      }}
                    />
                  </div>
                </div>

                <div className="lg:col-span-7 obsidian-glass rounded-2xl p-6 flex flex-col">
                  {activeLegacy ? (
                    <>
                      <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800/80">
                        <div>
                          <div className="flex items-center gap-2 text-xs text-slate-400">
                            <span className="font-mono-tech text-cyan-400">{activeLegacy.id}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono-tech">{activeLegacy.timestamp}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono-tech text-slate-300">
                              {activeLegacy.policyId}
                            </span>
                          </div>
                          <h2 className="font-display text-xl font-semibold text-slate-100 mt-1">
                            {activeLegacy.eventType}
                          </h2>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            triggerFileDownload(
                              JSON.stringify(activeLegacy, null, 2),
                              `${activeLegacy.id.toLowerCase()}-forensic.json`,
                              'application/json'
                            )
                          }
                          className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 transition-colors flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <Download className="w-3.5 h-3.5 text-cyan-400" />
                          <span>Export Record JSON</span>
                        </button>
                      </div>
                      <p className="text-sm text-slate-300 mt-4 leading-relaxed">
                        {activeLegacy.summary}
                      </p>
                      <div className="mt-5 p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2.5 text-xs">
                        <div className="flex items-center gap-2 text-slate-300 font-medium">
                          <Link2 className="w-4 h-4 text-cyan-400" />
                          <span>AuditService SHA-256 Chain Link</span>
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                          <span className="text-slate-400">Record SHA-256</span>
                          <span className="sm:col-span-2 font-mono-tech text-cyan-300 break-all">
                            {activeLegacy.sha256}
                          </span>
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                          <span className="text-slate-400">Previous Block</span>
                          <span className="sm:col-span-2 font-mono-tech text-slate-400 break-all">
                            {activeLegacy.prevHash}
                          </span>
                        </div>
                      </div>
                      <div className="mt-5 flex-1 flex flex-col">
                        <p className="text-xs font-medium text-slate-300 mb-2">Forensic Payload</p>
                        <pre className="flex-1 p-4 rounded-xl bg-[#04060A] border border-slate-800 font-mono-tech text-xs text-slate-200 overflow-x-auto leading-relaxed">
                          {JSON.stringify(
                            {
                              evidence_id: activeLegacy.id,
                              actor: activeLegacy.agentName,
                              target_resource: activeLegacy.resourceName,
                              verdict: activeLegacy.verdict,
                              policy_ref: activeLegacy.policyId,
                              telemetry: activeLegacy.forensicPayload,
                            },
                            null,
                            2
                          )}
                        </pre>
                      </div>
                    </>
                  ) : null}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
});
