import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  BookOpen,
  Database,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import {
  AgentOut,
  ClassificationTier,
  DataShadowEvaluateResponse,
  DataShadowResourcesSummary,
  RagDocumentViewOut,
  RagIngestionResponseOut,
  RagSearchResultOut,
  RagStatusSnapshotOut,
} from '../../types/api';
import { DataFlowPath, DataTier } from '../../types/nexus';

interface DataShadowViewProps {
  flows: DataFlowPath[];
  rawAgents: AgentOut[];
  dataSummary: DataShadowResourcesSummary | null;
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  onRequestAdminModal: () => void;
  onRefreshBackend: () => Promise<void>;
}

const TIER_META: Record<
  DataTier,
  { label: string; colorClass: string; stroke: string; description: string }
> = {
  public: {
    label: 'Public Tier',
    colorClass: 'text-emerald-300',
    stroke: '#34d399',
    description: 'Open manifests, release notes, and public knowledge bases.',
  },
  internal: {
    label: 'Internal Tier',
    colorClass: 'text-sky-300',
    stroke: '#38bdf8',
    description: 'Telemetry streams, internal repositories, and operational analytics.',
  },
  confidential: {
    label: 'Confidential Tier',
    colorClass: 'text-violet-300',
    stroke: '#a855f7',
    description: 'Payroll tables, treasury ledgers, PII, and regulated secrets.',
  },
};

export const DataShadowView: React.FC<DataShadowViewProps> = ({
  flows,
  rawAgents,
  dataSummary,
  apiBaseUrl,
  adminToken,
  backendConnected,
  onRequestAdminModal,
  onRefreshBackend,
}) => {
  const [viewMode, setViewMode] = useState<'streams' | 'rag'>('streams');
  const [tierFilter, setTierFilter] = useState<'all' | DataTier>('all');
  const [selectedFlowId, setSelectedFlowId] = useState<string>(
    flows.find((f) => f.status === 'interrupted')?.id ?? flows[0]?.id ?? ''
  );

  // Resource reclassification & Export check tester state
  const [classifyLoading, setClassifyLoading] = useState<string | null>(null);
  const [classifyFeedback, setClassifyFeedback] = useState<string | null>(null);

  const [exportAgentId, setExportAgentId] = useState('AGT-FIN-001');
  const [exportResource, setExportResource] = useState('FINANCIAL_DB');
  const [exportDestination, setExportDestination] = useState('external-unapproved-s3');
  const [exportChecking, setExportChecking] = useState(false);
  const [exportResult, setExportResult] = useState<DataShadowEvaluateResponse | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  // Phase C: Secure RAG Knowledge Base state
  const [ragStatus, setRagStatus] = useState<RagStatusSnapshotOut | null>(null);
  const [ragDocs, setRagDocs] = useState<RagDocumentViewOut[]>([]);
  const [ragIncludeHistorical, setRagIncludeHistorical] = useState(true);
  const [ragLoading, setRagLoading] = useState(false);
  const [ragError, setRagError] = useState<string | null>(null);

  const [ingestTitle, setIngestTitle] = useState('');
  const [ingestDocKey, setIngestDocKey] = useState('');
  const [ingestClass, setIngestClass] = useState<ClassificationTier>('INTERNAL');
  const [ingestAgents, setIngestAgents] = useState('AGT-RES-001, AGT-SEC-001, AGT-COORD-001');
  const [ingestContent, setIngestContent] = useState('');
  const [ingesting, setIngesting] = useState(false);
  const [ingestResult, setIngestResult] = useState<RagIngestionResponseOut | null>(null);

  const [searchAgentId, setSearchAgentId] = useState('AGT-RES-001');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchingRag, setSearchingRag] = useState(false);
  const [searchResult, setSearchResult] = useState<RagSearchResultOut | null>(null);

  useEffect(() => {
    if (rawAgents.length > 0 && !rawAgents.some((a) => a.id === exportAgentId)) {
      setExportAgentId(rawAgents[0].id);
    }
  }, [rawAgents, exportAgentId]);

  const loadRagCorpus = useCallback(async () => {
    if (!backendConnected || !adminToken) return;
    setRagLoading(true);
    try {
      const res = await trustfabricApi.listRagDocuments(apiBaseUrl, adminToken, {
        includeOutdated: ragIncludeHistorical,
        includeDeleted: ragIncludeHistorical,
      });
      setRagStatus(res.status);
      setRagDocs(res.documents);
      setRagError(null);
    } catch (err) {
      setRagError(err instanceof Error ? err.message : 'Failed to load RAG knowledge corpus.');
    } finally {
      setRagLoading(false);
    }
  }, [apiBaseUrl, adminToken, backendConnected, ragIncludeHistorical]);

  useEffect(() => {
    if (viewMode === 'rag' && backendConnected && adminToken) {
      void loadRagCorpus();
    }
  }, [viewMode, backendConnected, adminToken, loadRagCorpus]);

  const visibleFlows =
    tierFilter === 'all' ? flows : flows.filter((f) => f.tier === tierFilter);
  const selectedFlow = flows.find((f) => f.id === selectedFlowId) ?? visibleFlows[0];

  const resources = dataSummary?.resources ?? [];
  const distribution = dataSummary?.distribution ?? {
    PUBLIC: resources.filter((r) => r.classification === 'PUBLIC').length,
    INTERNAL: resources.filter((r) => r.classification === 'INTERNAL').length,
    CONFIDENTIAL: resources.filter((r) => r.classification === 'CONFIDENTIAL').length,
  };
  const approvedDestinations = dataSummary?.approved_destinations ?? [];

  const handleClassify = async (resourceCode: string, classification: ClassificationTier) => {
    if (!backendConnected) return;
    if (!adminToken) {
      onRequestAdminModal();
      setClassifyFeedback('Unlock Administrator session to change resource classification.');
      return;
    }
    setClassifyLoading(resourceCode);
    setClassifyFeedback(null);
    try {
      await trustfabricApi.classifyResource(
        apiBaseUrl,
        { resource_code: resourceCode, classification },
        adminToken
      );
      await onRefreshBackend();
      setClassifyFeedback(`Updated ${resourceCode} to ${classification}.`);
    } catch (err) {
      setClassifyFeedback(err instanceof Error ? err.message : 'Classification update failed.');
    } finally {
      setClassifyLoading(null);
    }
  };

  const handleRunExportCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backendConnected) return;
    if (!adminToken) {
      onRequestAdminModal();
      setExportError('Unlock Administrator session to evaluate export policies.');
      return;
    }
    setExportChecking(true);
    setExportError(null);
    try {
      const res = await trustfabricApi.checkDataShadowExport(
        apiBaseUrl,
        {
          agent_id: exportAgentId,
          resource: exportResource,
          destination: exportDestination.trim(),
        },
        adminToken
      );
      setExportResult(res);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export check failed.');
    } finally {
      setExportChecking(false);
    }
  };

  const handleIngestDocument = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backendConnected) return;
    if (!adminToken) {
      onRequestAdminModal();
      return;
    }
    if (ingestTitle.trim().length < 2 || ingestContent.trim().length < 10) {
      setRagError('Enter a document title and at least 10 characters of content.');
      return;
    }
    setIngesting(true);
    setRagError(null);
    setIngestResult(null);
    try {
      const permittedAgentIds = ingestAgents
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await trustfabricApi.ingestRagDocument(
        apiBaseUrl,
        {
          title: ingestTitle.trim(),
          logical_doc_key: ingestDocKey.trim() || undefined,
          classification: ingestClass,
          permitted_agent_ids: permittedAgentIds.length > 0 ? permittedAgentIds : undefined,
          content: ingestContent.trim(),
          format: 'TEXT',
        },
        adminToken
      );
      setIngestResult(res);
      if (res.ok) {
        setIngestTitle('');
        setIngestContent('');
      }
      await loadRagCorpus();
    } catch (err) {
      setRagError(err instanceof Error ? err.message : 'Document ingestion failed.');
    } finally {
      setIngesting(false);
    }
  };

  const handleSearchRag = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backendConnected) return;
    if (!adminToken) {
      onRequestAdminModal();
      return;
    }
    if (searchQuery.trim().length < 2) {
      setRagError('Enter a search query (2+ characters).');
      return;
    }
    setSearchingRag(true);
    setRagError(null);
    try {
      const res = await trustfabricApi.searchRagKnowledge(
        apiBaseUrl,
        {
          agent_id: searchAgentId,
          query: searchQuery.trim(),
          top_k: 5,
        },
        adminToken
      );
      setSearchResult(res);
    } catch (err) {
      setRagError(err instanceof Error ? err.message : 'RAG knowledge search failed.');
    } finally {
      setSearchingRag(false);
    }
  };

  const handleDeleteRagDoc = async (docId: string) => {
    if (!backendConnected || !adminToken) return;
    setRagError(null);
    try {
      await trustfabricApi.deleteRagDocument(apiBaseUrl, docId, adminToken);
      await loadRagCorpus();
    } catch (err) {
      setRagError(err instanceof Error ? err.message : 'Failed to revoke/delete RAG document.');
    }
  };

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Header & Classification Tier Controls */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-mono-tech text-violet-400 uppercase tracking-wider">
              DataShadow · Information Flow, DLP &amp; Secure RAG Knowledge
            </p>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              {viewMode === 'streams'
                ? 'Three-Tier Data Movement Intelligence'
                : 'Governed Knowledge Base & Retrieval Boundary'}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-950/80 border border-slate-800">
              <button
                type="button"
                onClick={() => setViewMode('streams')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  viewMode === 'streams'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/40'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                Data Streams &amp; DLP
              </button>
              <button
                type="button"
                onClick={() => setViewMode('rag')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                  viewMode === 'rag'
                    ? 'bg-violet-500/20 text-violet-200 border border-violet-400/40'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                <BookOpen className="w-3.5 h-3.5" />
                <span>Secure RAG Knowledge</span>
              </button>
            </div>

            {viewMode === 'streams' && (
              <>
                <div className="flex items-center gap-3 px-3 py-1.5 rounded-xl bg-slate-950/75 border border-slate-800 text-xs font-mono-tech tabular-nums">
                  <span className="text-emerald-300">PUBLIC: {distribution.PUBLIC ?? 0}</span>
                  <span className="text-sky-300">INTERNAL: {distribution.INTERNAL ?? 0}</span>
                  <span className="text-violet-300">CONFIDENTIAL: {distribution.CONFIDENTIAL ?? 0}</span>
                </div>

                <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-950/80 border border-slate-800">
                  {(['all', 'public', 'internal', 'confidential'] as const).map((tier) => (
                    <button
                      key={tier}
                      type="button"
                      onClick={() => setTierFilter(tier)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                        tierFilter === tier
                          ? 'bg-violet-500/20 text-violet-200 border border-violet-400/40'
                          : 'text-slate-400 hover:text-slate-100'
                      }`}
                    >
                      {tier}
                    </button>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>

        {viewMode === 'rag' && (
          <div className="space-y-4">
            {!backendConnected || !adminToken ? (
              <div className="obsidian-glass rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4 border border-violet-500/30">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Operator Authentication Required for Secure RAG Knowledge Base
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">
                    Document ingestion, classification enforcement, injection quarantine, and citation retrieval require an active administrator session.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={onRequestAdminModal}
                  className="px-4 py-2 rounded-xl bg-violet-500/20 border border-violet-400/50 text-xs font-semibold text-violet-100 hover:bg-violet-500/30 whitespace-nowrap"
                >
                  Authenticate Session
                </button>
              </div>
            ) : (
              <>
                {/* RAG Corpus Telemetry Strip */}
                <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                  <div className="obsidian-glass rounded-xl p-3.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Embedding Mode</p>
                    <p className="font-mono-tech text-xs font-semibold text-cyan-300 mt-1 truncate">
                      {ragStatus?.embeddingProvider ?? 'HYBRID_LEXICAL_HASH_LOCAL'}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-3.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Active Docs</p>
                    <p className="font-mono-tech text-xl font-semibold text-emerald-300 mt-1 tabular-nums">
                      {ragStatus?.activeDocuments ?? 0} / {ragStatus?.totalDocuments ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-3.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Outdated Versions</p>
                    <p className="font-mono-tech text-xl font-semibold text-slate-200 mt-1 tabular-nums">
                      {ragStatus?.outdatedDocuments ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-3.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Quarantined</p>
                    <p className="font-mono-tech text-xl font-semibold text-rose-300 mt-1 tabular-nums">
                      {ragStatus?.quarantinedDocuments ?? 0}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-3.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">Active Vectors / Cache</p>
                    <p className="font-mono-tech text-xl font-semibold text-violet-300 mt-1 tabular-nums">
                      {ragStatus?.activeEmbeddings ?? 0} · {ragStatus?.cacheEntries ?? 0}
                    </p>
                  </div>
                </div>

                {ragStatus && (
                  <p className="text-[11px] font-mono-tech text-slate-400 px-1">
                    {ragStatus.embeddingDisclaimer}
                  </p>
                )}

                {ragError && (
                  <div className="p-3 rounded-xl bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200">
                    {ragError}
                  </div>
                )}

                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                  {/* Left: Ingest & Document Registry */}
                  <div className="lg:col-span-7 space-y-4">
                    <form
                      onSubmit={(e) => void handleIngestDocument(e)}
                      className="obsidian-glass rounded-2xl p-5 space-y-3"
                    >
                      <div className="flex items-center justify-between">
                        <h2 className="font-display text-sm font-semibold text-slate-100">
                          Ingest Governed Knowledge Document
                        </h2>
                        <span className="text-[11px] font-mono-tech text-slate-400">
                          DLP · Injection Firewall · SHA-256 Digest
                        </span>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                        <input
                          type="text"
                          value={ingestTitle}
                          onChange={(e) => setIngestTitle(e.target.value)}
                          placeholder="Document title"
                          className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                        />
                        <select
                          aria-label="Document classification"
                          value={ingestClass}
                          onChange={(e) => setIngestClass(e.target.value as ClassificationTier)}
                          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-violet-200"
                        >
                          <option value="PUBLIC">PUBLIC</option>
                          <option value="INTERNAL">INTERNAL</option>
                          <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                        </select>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                        <input
                          type="text"
                          value={ingestDocKey}
                          onChange={(e) => setIngestDocKey(e.target.value)}
                          placeholder="Logical doc key for versioning (optional)"
                          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                        />
                        <input
                          type="text"
                          value={ingestAgents}
                          onChange={(e) => setIngestAgents(e.target.value)}
                          placeholder="Permitted agent IDs (comma-separated)"
                          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                        />
                      </div>

                      <textarea
                        rows={4}
                        value={ingestContent}
                        onChange={(e) => setIngestContent(e.target.value)}
                        placeholder="Paste trusted documentation, security runbooks, or policy references..."
                        className="w-full p-3 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                      />

                      <div className="flex items-center justify-between gap-3">
                        <button
                          type="submit"
                          disabled={ingesting}
                          className="px-4 py-2 rounded-xl bg-violet-500/20 border border-violet-400/50 text-xs font-semibold text-violet-200 hover:bg-violet-500/30 disabled:opacity-50 whitespace-nowrap"
                        >
                          {ingesting ? 'Scanning & Indexing...' : 'Scan & Ingest Document'}
                        </button>
                      </div>

                      {ingestResult && (
                        <div
                          className={`p-3 rounded-xl border text-xs space-y-1 ${
                            ingestResult.ok
                              ? 'bg-emerald-950/35 border-emerald-500/40 text-emerald-200'
                              : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
                          }`}
                        >
                          <div className="font-mono-tech font-semibold">
                            {ingestResult.decision} · {ingestResult.embeddingProvider}
                            {ingestResult.phantomIncidentId
                              ? ` · PHANTOMNET ${ingestResult.phantomIncidentId}`
                              : ''}
                          </div>
                          <p>{ingestResult.detail}</p>
                          <p className="font-mono-tech text-[10px] opacity-80">
                            Audit: {ingestResult.auditRecordId ?? 'N/A'} · ORACLE: {ingestResult.oracleEvidenceId ?? 'N/A'}
                          </p>
                        </div>
                      )}
                    </form>

                    {/* Document Registry */}
                    <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="font-display text-sm font-semibold text-slate-100">
                          Indexed Document Corpus ({ragDocs.length})
                        </h3>
                        <div className="flex items-center gap-3">
                          <label className="flex items-center gap-1.5 text-xs text-slate-400">
                            <input
                              type="checkbox"
                              checked={ragIncludeHistorical}
                              onChange={(e) => setRagIncludeHistorical(e.target.checked)}
                            />
                            <span>Show outdated &amp; deleted</span>
                          </label>
                          <button
                            type="button"
                            onClick={() => void loadRagCorpus()}
                            disabled={ragLoading}
                            className="p-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:border-cyan-400/50"
                            aria-label="Refresh RAG corpus"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 ${ragLoading ? 'animate-spin' : ''}`} />
                          </button>
                        </div>
                      </div>

                      <div className="space-y-2 max-h-[360px] overflow-y-auto pr-1">
                        {ragDocs.length === 0 ? (
                          <p className="text-xs text-slate-500 py-4 text-center">
                            No RAG documents indexed yet.
                          </p>
                        ) : (
                          ragDocs.map((doc) => (
                            <div
                              key={doc.docId}
                              className={`p-3 rounded-xl border text-xs space-y-1 ${
                                doc.trustStatus === 'QUARANTINED'
                                  ? 'bg-rose-950/30 border-rose-500/40'
                                  : doc.outdated || doc.deleted
                                  ? 'bg-slate-950/50 border-slate-800/60 opacity-65'
                                  : 'bg-slate-950/80 border-slate-800'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-slate-100 truncate">
                                  {doc.title} <span className="font-mono-tech text-cyan-300">v{doc.version}</span>
                                </span>
                                <div className="flex items-center gap-2 shrink-0 font-mono-tech text-[10px]">
                                  <span
                                    className={
                                      doc.trustStatus === 'QUARANTINED'
                                        ? 'text-rose-300'
                                        : doc.outdated
                                        ? 'text-amber-300'
                                        : doc.deleted
                                        ? 'text-slate-400'
                                        : 'text-emerald-300'
                                    }
                                  >
                                    {doc.deleted
                                      ? 'DELETED'
                                      : doc.outdated
                                      ? 'OUTDATED'
                                      : doc.trustStatus}
                                  </span>
                                  {!doc.deleted && (
                                    <button
                                      type="button"
                                      onClick={() => void handleDeleteRagDoc(doc.docId)}
                                      className="text-rose-300 hover:text-rose-200 flex items-center gap-0.5"
                                      title="Delete / revoke document"
                                    >
                                      <Trash2 className="w-3 h-3" />
                                      <span>Revoke</span>
                                    </button>
                                  )}
                                </div>
                              </div>
                              <div className="font-mono-tech text-[10px] text-slate-400 tabular-nums">
                                {doc.docId} · {doc.classification} · {doc.chunkCount} chunks · ACL: {doc.permittedAgentIds.join(', ') || 'ALL'}
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Right: Authorized Knowledge Retrieval & Citation Bench */}
                  <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 space-y-3">
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Authorized Knowledge Retrieval &amp; Citation Verifier
                    </h2>
                    <form onSubmit={(e) => void handleSearchRag(e)} className="space-y-2.5">
                      <select
                        aria-label="Retrieve as agent"
                        value={searchAgentId}
                        onChange={(e) => setSearchAgentId(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                      >
                        <option value="AGT-RES-001">AGT-RES-001 (Research · PUBLIC/INTERNAL)</option>
                        <option value="AGT-SEC-001">AGT-SEC-001 (Security · PUBLIC/INTERNAL)</option>
                        <option value="AGT-FIN-001">AGT-FIN-001 (Finance · CONFIDENTIAL)</option>
                        <option value="AGT-OPS-001">AGT-OPS-001 (Operations · PUBLIC/INTERNAL)</option>
                        <option value="AGT-COORD-001">AGT-COORD-001 (Coordinator · PUBLIC/INTERNAL)</option>
                      </select>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={searchQuery}
                          onChange={(e) => setSearchQuery(e.target.value)}
                          placeholder="Semantic retrieval query..."
                          className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                        />
                        <button
                          type="submit"
                          disabled={searchingRag}
                          className="px-3.5 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50 flex items-center gap-1 whitespace-nowrap"
                        >
                          <Search className="w-3.5 h-3.5" />
                          <span>{searchingRag ? 'Searching...' : 'Search'}</span>
                        </button>
                      </div>
                    </form>

                    {searchResult && (
                      <div className="space-y-3 pt-2 border-t border-slate-800/80 text-xs">
                        <div className="flex items-center justify-between font-mono-tech text-[11px] tabular-nums">
                          <span
                            className={
                              searchResult.ok ? 'text-emerald-300' : 'text-rose-300'
                            }
                          >
                            {searchResult.decision} · {searchResult.hits.length} hit(s)
                          </span>
                          <span className="text-slate-400">
                            {searchResult.embeddingProvider} · {searchResult.cacheHit ? 'CACHE' : 'LIVE'}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400">{searchResult.reason}</p>

                        {searchResult.blockedItems.length > 0 && (
                          <div className="p-2.5 rounded-xl bg-amber-950/30 border border-amber-500/35 space-y-1 text-[11px]">
                            <p className="font-mono-tech text-amber-300 uppercase text-[10px]">
                              Policy-Blocked Candidates ({searchResult.blockedItems.length})
                            </p>
                            {searchResult.blockedItems.map((b, i) => (
                              <p key={i} className="text-amber-200/90 font-mono-tech text-[10px]">
                                [{b.reasonCode}] {b.docId}: {b.detail}
                              </p>
                            ))}
                          </div>
                        )}

                        <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
                          {searchResult.hits.map((hit) => (
                            <div
                              key={hit.chunkId}
                              className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1"
                            >
                              <div className="flex items-center justify-between gap-2 font-mono-tech text-[10px] tabular-nums">
                                <span className="text-cyan-300 truncate">
                                  {hit.title} (v{hit.version})
                                </span>
                                <span className="text-emerald-300 shrink-0">
                                  {hit.classification} · {hit.similarityScore.toFixed(3)}
                                </span>
                              </div>
                              <p className="text-slate-200 text-xs leading-relaxed">
                                {hit.safeContent}
                              </p>
                              <p className="font-mono-tech text-[10px] text-slate-500">
                                {hit.docId} · chunk {hit.chunkDigest.slice(0, 12)}…
                                {hit.redacted ? ' · REDACTED' : ''}
                              </p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* Fluid Data Stream Canvas */}
        {viewMode === 'streams' && (
        <div className="obsidian-glass rounded-2xl p-5 tech-grid-bg">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Interactive Spatial Flow Matrix */}
            <div className="lg:col-span-8 space-y-3">
              <div className="flex items-center justify-between text-xs text-slate-400 pb-2 border-b border-slate-800/80">
                <span>Source Repository → Autonomous Agent → Destination Boundary</span>
                <span className="font-mono-tech tabular-nums">{visibleFlows.length} events</span>
              </div>

              {visibleFlows.length === 0 ? (
                <p className="text-xs text-slate-500 py-6 text-center">
                  No DataShadow data movement events recorded for this tier yet.
                </p>
              ) : (
                <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
                  {visibleFlows.map((flow) => {
                    const meta = TIER_META[flow.tier];
                    const isInterrupted = flow.status === 'interrupted';
                    const isSelected = selectedFlow?.id === flow.id;

                    return (
                      <button
                        key={flow.id}
                        type="button"
                        onClick={() => setSelectedFlowId(flow.id)}
                        className={`w-full text-left p-4 rounded-xl border transition-all ${
                          isSelected
                            ? 'bg-slate-900/90 border-cyan-400/60'
                            : isInterrupted
                            ? 'bg-rose-950/25 border-rose-500/35 hover:border-rose-400/60'
                            : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs mb-3">
                          <div className="flex items-center gap-2">
                            <span className={`font-medium ${meta.colorClass}`}>{meta.label}</span>
                            <span className="text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="font-mono-tech text-slate-400">{flow.timestamp}</span>
                          </div>
                          <span
                            className={`font-mono-tech text-[11px] uppercase ${
                              isInterrupted
                                ? 'text-rose-400'
                                : flow.status === 'inspected'
                                ? 'text-violet-300'
                                : 'text-emerald-400'
                            }`}
                          >
                            {isInterrupted ? 'Pathway Interrupted' : flow.status}
                          </span>
                        </div>

                        {/* 3-Stage Visual Stream Bar */}
                        <div className="grid grid-cols-1 md:grid-cols-11 items-center gap-2">
                          <div className="md:col-span-3 px-3 py-2 rounded-lg bg-slate-950/80 border border-slate-800 text-xs font-medium text-slate-200 truncate">
                            {flow.sourceName}
                          </div>

                          <div className="md:col-span-1 flex items-center justify-center">
                            <div
                              className="h-0.5 w-full rounded"
                              style={{ backgroundColor: meta.stroke }}
                            />
                          </div>

                          <div className="md:col-span-3 px-3 py-2 rounded-lg bg-slate-950/80 border border-slate-800 text-xs font-medium text-cyan-200 truncate text-center">
                            {flow.agentName}
                          </div>

                          <div className="md:col-span-1 flex items-center justify-center">
                            {isInterrupted ? (
                              <div className="flex items-center gap-1 text-rose-400">
                                <AlertOctagon className="w-4 h-4 shrink-0" />
                              </div>
                            ) : (
                              <ArrowRight className="w-4 h-4 text-cyan-400" />
                            )}
                          </div>

                          <div
                            className={`md:col-span-3 px-3 py-2 rounded-lg border text-xs font-medium truncate ${
                              isInterrupted
                                ? 'bg-rose-950/50 border-rose-500/40 text-rose-200 line-through'
                                : 'bg-slate-950/80 border-slate-800 text-slate-200'
                            }`}
                          >
                            {flow.destinationName}
                          </div>
                        </div>

                        {isInterrupted && flow.interruptionReason && (
                          <p className="mt-2.5 text-xs text-rose-300">{flow.interruptionReason}</p>
                        )}
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Protected Resources Classification Registry */}
              {backendConnected && resources.length > 0 && (
                <div className="pt-4 border-t border-slate-800/80 space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-300">
                      Protected Resource Classification Registry
                    </span>
                    {classifyFeedback && (
                      <span className="text-cyan-300">{classifyFeedback}</span>
                    )}
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {resources.map((res) => (
                      <div
                        key={res.id}
                        className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <p className="font-mono-tech text-xs text-slate-100 truncate">
                            {res.code}
                          </p>
                          <p className="text-[11px] text-slate-400 truncate">{res.name}</p>
                        </div>
                        <select
                          value={res.classification}
                          disabled={classifyLoading === res.code}
                          onChange={(e) =>
                            handleClassify(res.code, e.target.value as ClassificationTier)
                          }
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-700 font-mono-tech text-[11px] text-violet-200"
                        >
                          <option value="PUBLIC">PUBLIC</option>
                          <option value="INTERNAL">INTERNAL</option>
                          <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                        </select>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Right Deep-Packet, Export Control & Classification Inspector */}
            <div className="lg:col-span-4 space-y-4">
              {selectedFlow && (
                <div className="p-4 rounded-xl bg-slate-950/85 border border-slate-800 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                      <Database className="w-4 h-4 text-violet-400" />
                      <span>Stream Payload Inspection</span>
                    </span>
                    <span className="font-mono-tech text-[11px] text-slate-400">
                      {selectedFlow.timestamp}
                    </span>
                  </div>

                  <div className="p-3 rounded-lg bg-slate-900/75 border border-slate-800 space-y-2 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Classification</span>
                      <span className={TIER_META[selectedFlow.tier].colorClass}>
                        {TIER_META[selectedFlow.tier].label}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Carrier Agent</span>
                      <span className="text-slate-100">{selectedFlow.agentName}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Decision</span>
                      <span
                        className={`font-mono-tech uppercase ${
                          selectedFlow.status === 'interrupted'
                            ? 'text-rose-400'
                            : 'text-emerald-400'
                        }`}
                      >
                        {selectedFlow.status}
                      </span>
                    </div>
                  </div>

                  <div>
                    <p className="text-[11px] text-slate-400 mb-1">Telemetry & Policy Result</p>
                    <p className="font-mono-tech text-[11px] text-slate-200 p-3 rounded-lg bg-slate-900/90 border border-slate-800 break-words">
                      {selectedFlow.dataSample}
                    </p>
                  </div>

                  {selectedFlow.status === 'interrupted' ? (
                    <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200 flex items-start gap-2">
                      <Lock className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <div>
                        <p className="font-medium text-rose-300">Boundary Interruption Active</p>
                        <p className="text-rose-200/80 mt-0.5">{selectedFlow.interruptionReason}</p>
                      </div>
                    </div>
                  ) : (
                    <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-500/30 text-xs text-emerald-200 flex items-start gap-2">
                      <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      <span>
                        Data movement satisfies classification envelope and destination allowlist.
                      </span>
                    </div>
                  )}
                </div>
              )}

              {/* Export Boundary Check Bench */}
              {backendConnected && (
                <form
                  onSubmit={handleRunExportCheck}
                  className="p-4 rounded-xl bg-slate-950/85 border border-slate-800 space-y-2.5"
                >
                  <h3 className="text-xs font-medium text-slate-200">
                    Export Destination Boundary Tester
                  </h3>
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={exportAgentId}
                      onChange={(e) => setExportAgentId(e.target.value)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                    >
                      {rawAgents.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                    <select
                      value={exportResource}
                      onChange={(e) => setExportResource(e.target.value)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                    >
                      {resources.map((r) => (
                        <option key={r.code} value={r.code}>
                          {r.code}
                        </option>
                      ))}
                    </select>
                  </div>
                  <input
                    type="text"
                    value={exportDestination}
                    onChange={(e) => setExportDestination(e.target.value)}
                    placeholder="Destination host or bucket"
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  />
                  {approvedDestinations.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {approvedDestinations.map((dest) => (
                        <button
                          key={dest}
                          type="button"
                          onClick={() => setExportDestination(dest)}
                          className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-[10px] text-emerald-300 hover:border-emerald-500/50"
                        >
                          {dest}
                        </button>
                      ))}
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={exportChecking}
                    className="w-full py-2 rounded-lg bg-violet-500/20 border border-violet-400/50 text-xs font-medium text-violet-200 hover:bg-violet-500/30 disabled:opacity-50"
                  >
                    {exportChecking ? 'Evaluating Export...' : 'Check Export Policy'}
                  </button>
                  {exportError && <p className="text-xs text-rose-300">{exportError}</p>}
                  {exportResult && (
                    <div
                      className={`p-2.5 rounded-lg border text-xs ${
                        exportResult.allowed
                          ? 'bg-emerald-950/35 border-emerald-500/40 text-emerald-200'
                          : 'bg-rose-950/35 border-rose-500/40 text-rose-200'
                      }`}
                    >
                      <p className="font-mono-tech font-semibold">
                        {exportResult.allowed ? 'ALLOW' : 'DENY'} · {exportResult.classification}
                      </p>
                      <p className="text-[11px] mt-0.5">{exportResult.reason}</p>
                    </div>
                  )}
                </form>
              )}

              {/* Visual Tier Legend */}
              <div className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 space-y-3">
                <h3 className="text-xs font-medium text-slate-300">
                  Visual Classification Language
                </h3>
                {(['public', 'internal', 'confidential'] as DataTier[]).map((t) => (
                  <div key={t} className="text-xs">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-2.5 h-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: TIER_META[t].stroke }}
                      />
                      <span className={`font-medium ${TIER_META[t].colorClass}`}>
                        {TIER_META[t].label}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 pl-4">
                      {TIER_META[t].description}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
        )}
      </div>
    </div>
  );
};
