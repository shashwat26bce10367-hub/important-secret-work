import React, { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Lock, Plus, ShieldAlert, XCircle } from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import {
  AgentOut,
  AllowedAction,
  DataShadowEvaluateResponse,
  ResourceOut,
} from '../../types/api';
import { DataTier, SecurityPolicy } from '../../types/nexus';

interface PolicyArchitectViewProps {
  policies: SecurityPolicy[];
  rawAgents: AgentOut[];
  rawResources: ResourceOut[];
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  onRequestAdminModal: () => void;
  onRefreshBackend: () => Promise<void>;
}

export const PolicyArchitectView: React.FC<PolicyArchitectViewProps> = ({
  policies,
  rawAgents,
  rawResources,
  apiBaseUrl,
  adminToken,
  backendConnected,
  onRequestAdminModal,
  onRefreshBackend,
}) => {
  const [selectedId, setSelectedId] = useState<string>(policies[0]?.id ?? '');
  const [showBuilder, setShowBuilder] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; text: string } | null>(
    null
  );

  // New rule builder state
  const [name, setName] = useState('');
  const [subjectScope, setSubjectScope] = useState('Customer Support');
  const [actionScope, setActionScope] = useState('export');
  const [resourceClassification, setResourceClassification] = useState<DataTier | 'decoy' | 'any'>(
    'confidential'
  );
  const [resourceCode, setResourceCode] = useState('*');
  const [condition, setCondition] = useState("classification == 'CONFIDENTIAL'");
  const [effect, setEffect] = useState<'allow' | 'deny' | 'quarantine'>('deny');

  // Interactive Policy Test Bench state
  const [benchAgentId, setBenchAgentId] = useState('AGT-HR-001');
  const [benchResource, setBenchResource] = useState('EMPLOYEE_DB');
  const [benchAction, setBenchAction] = useState<AllowedAction>('read');
  const [benchDest, setBenchDest] = useState('');
  const [benchResult, setBenchResult] = useState<DataShadowEvaluateResponse | null>(null);

  useEffect(() => {
    if (rawAgents.length > 0 && !rawAgents.some((a) => a.id === benchAgentId)) {
      setBenchAgentId(rawAgents[0].id);
    }
  }, [rawAgents, benchAgentId]);

  useEffect(() => {
    if (rawResources.length > 0 && !rawResources.some((r) => r.code === benchResource)) {
      setBenchResource(rawResources[0].code);
    }
  }, [rawResources, benchResource]);

  const selected = policies.find((p) => p.id === selectedId) ?? policies[0];

  const handleToggle = async (pol: SecurityPolicy) => {
    if (!backendConnected) {
      setFeedback({
        type: 'error',
        text: 'Security Gateway is offline (read-only mode). Policy modifications require a live, authenticated backend.',
      });
      return;
    }
    if (!adminToken) {
      onRequestAdminModal();
      setFeedback({ type: 'error', text: 'Unlock Administrator session to modify policies.' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      await trustfabricApi.updatePolicy(
        apiBaseUrl,
        pol.id,
        { enabled: !pol.enabled },
        adminToken
      );
      await onRefreshBackend();
      setFeedback({
        type: 'success',
        text: `Policy ${pol.id} ${!pol.enabled ? 'enabled' : 'paused'}.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Policy update failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;

    if (!backendConnected) {
      setFeedback({
        type: 'error',
        text: 'Security Gateway is offline (read-only mode). Creating policy rules requires a live, authenticated backend.',
      });
      return;
    }

    if (!adminToken) {
      onRequestAdminModal();
      setFeedback({ type: 'error', text: 'Unlock Administrator session to create policies.' });
      return;
    }

    setBusy(true);
    setFeedback(null);
    try {
      const clsMap: Record<string, 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'ANY'> = {
        public: 'PUBLIC',
        internal: 'INTERNAL',
        confidential: 'CONFIDENTIAL',
        any: 'ANY',
        decoy: 'ANY',
      };
      const effMap: Record<string, 'ALLOW' | 'DENY' | 'QUARANTINE'> = {
        allow: 'ALLOW',
        deny: 'DENY',
        quarantine: 'QUARANTINE',
      };
      const created = await trustfabricApi.createPolicy(
        apiBaseUrl,
        {
          name: name.trim(),
          description: `Rule enforcing ${effect.toUpperCase()} for ${subjectScope} on ${resourceClassification}.`,
          enabled: true,
          priority: 8,
          subject_role: subjectScope.replace(/^Role:\s*/i, '').trim() || 'ANY',
          action_scope: actionScope.trim() || '*',
          resource_classification: clsMap[resourceClassification] ?? 'ANY',
          resource_code: resourceCode.trim() || '*',
          condition_expression: condition.trim() || 'true',
          effect: effMap[effect] ?? 'DENY',
        },
        adminToken
      );
      await onRefreshBackend();
      setSelectedId(created.id);
      setName('');
      setShowBuilder(false);
      setFeedback({ type: 'success', text: `Created policy ${created.id} (${created.name}).` });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Policy creation failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  const runPolicyTest = async () => {
    setFeedback(null);
    if (!backendConnected) {
      setBenchResult(null);
      setFeedback({
        type: 'error',
        text: 'Security Gateway is offline (read-only mode). Policy evaluation requires a live, authenticated backend.',
      });
      return;
    }

    if (!adminToken) {
      onRequestAdminModal();
      setFeedback({
        type: 'error',
        text: 'Unlock Administrator session to evaluate policies against the Security Gateway.',
      });
      return;
    }

    setBusy(true);
    try {
      const res = await trustfabricApi.evaluateDataShadow(
        apiBaseUrl,
        {
          agent_id: benchAgentId,
          resource: benchResource,
          action: benchAction,
          destination: benchDest.trim() || null,
        },
        adminToken
      );
      setBenchResult(res);
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Policy evaluation failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Header */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-mono-tech text-cyan-400 uppercase tracking-wider">
              Policy Architect · Visual Rule Synthesis
            </p>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              Autonomous Boundary Policy Engineering
            </h1>
          </div>

          <button
            type="button"
            onClick={() => setShowBuilder((v) => !v)}
            className="px-4 py-2 rounded-xl bg-cyan-500/15 border border-cyan-400/40 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <Plus className="w-4 h-4" />
            <span>{showBuilder ? 'Close Rule Builder' : 'New Policy Rule'}</span>
          </button>
        </div>

        {feedback && (
          <div
            className={`px-4 py-2.5 rounded-xl text-xs border ${
              feedback.type === 'success'
                ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
            }`}
          >
            {feedback.text}
          </div>
        )}

        {/* Rule Synthesis Drawer */}
        {showBuilder && (
          <form
            onSubmit={handleCreate}
            className="obsidian-glass rounded-2xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 border border-cyan-500/40"
          >
            <div>
              <label className="block text-xs text-slate-400 mb-1">Policy Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Block Support Export"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Subject Role</label>
              <input
                type="text"
                value={subjectScope}
                onChange={(e) => setSubjectScope(e.target.value)}
                placeholder="ANY, Finance, HR, Research..."
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Action Scope</label>
              <input
                type="text"
                value={actionScope}
                onChange={(e) => setActionScope(e.target.value)}
                placeholder="read,update,export or *"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono-tech text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Resource Classification</label>
              <select
                value={resourceClassification}
                onChange={(e) =>
                  setResourceClassification(e.target.value as DataTier | 'decoy' | 'any')
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              >
                <option value="confidential">CONFIDENTIAL</option>
                <option value="internal">INTERNAL</option>
                <option value="public">PUBLIC</option>
                <option value="any">ANY</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Resource Code (* for any)</label>
              <input
                type="text"
                value={resourceCode}
                onChange={(e) => setResourceCode(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono-tech text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <label className="block text-xs text-slate-400 mb-1">Decision Gate</label>
                <select
                  value={effect}
                  onChange={(e) => setEffect(e.target.value as 'allow' | 'deny' | 'quarantine')}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                >
                  <option value="deny">Deny</option>
                  <option value="quarantine">Quarantine</option>
                  <option value="allow">Allow</option>
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap"
              >
                Deploy Rule
              </button>
            </div>
          </form>
        )}

        {/* Main Engineered Workspace */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Policy Catalog */}
          <div className="lg:col-span-5 obsidian-glass rounded-2xl p-4 space-y-2.5">
            <h2 className="text-xs font-medium text-slate-400 uppercase tracking-wider pb-2 border-b border-slate-800/80">
              Active Policy Gates ({policies.filter((p) => p.enabled).length}/{policies.length})
            </h2>
            {policies.map((pol) => {
              const isSelected = selected?.id === pol.id;
              return (
                <div
                  key={pol.id}
                  className={`p-3.5 rounded-xl border transition-all ${
                    isSelected
                      ? 'bg-slate-900/95 border-cyan-400/60'
                      : 'bg-slate-900/55 border-slate-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => setSelectedId(pol.id)}
                      className="text-left flex-1 min-w-0"
                    >
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono-tech text-cyan-400">{pol.id}</span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span
                          className={`font-mono-tech uppercase ${
                            pol.effect === 'allow'
                              ? 'text-emerald-400'
                              : pol.effect === 'quarantine'
                              ? 'text-rose-400'
                              : 'text-amber-300'
                          }`}
                        >
                          {pol.effect}
                        </span>
                      </div>
                      <p className="font-display text-sm font-semibold text-slate-100 mt-1">
                        {pol.name}
                      </p>
                      <p className="text-xs text-slate-400 mt-0.5 line-clamp-1">
                        {pol.description}
                      </p>
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleToggle(pol)}
                      className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors shrink-0 ${
                        pol.enabled
                          ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                          : 'bg-slate-800 text-slate-400 border border-slate-700'
                      }`}
                    >
                      {pol.enabled ? 'Enabled' : 'Paused'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Right Policy Flow Visualizer & Live Test Bench */}
          <div className="lg:col-span-7 space-y-5">
            {selected && (
              <div className="obsidian-glass rounded-2xl p-6 tech-grid-bg">
                <div className="flex items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
                  <div>
                    <span className="font-mono-tech text-xs text-cyan-400">
                      {selected.id} · Priority {selected.priority}
                    </span>
                    <h2 className="font-display text-xl font-semibold text-slate-100 mt-0.5">
                      {selected.name}
                    </h2>
                  </div>
                  <span className="font-mono-tech text-xs text-slate-400 tabular-nums">
                    {selected.hitCount24h.toLocaleString()} evaluations
                  </span>
                </div>

                <p className="text-xs text-slate-300 mt-3">{selected.description}</p>

                <div className="mt-5 grid grid-cols-1 md:grid-cols-5 items-stretch gap-2">
                  <div className="p-3 rounded-xl bg-slate-950/85 border border-slate-800">
                    <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Subject</p>
                    <p className="text-xs font-medium text-slate-100 mt-1">
                      {selected.subjectScope}
                    </p>
                  </div>
                  <div className="hidden md:flex items-center justify-center text-cyan-500">
                    <ArrowRight className="w-4 h-4" />
                  </div>
                  <div className="p-3 rounded-xl bg-slate-950/85 border border-slate-800">
                    <p className="text-[10px] font-mono-tech text-slate-400 uppercase">
                      Action & Tier
                    </p>
                    <p className="font-mono-tech text-[11px] text-cyan-300 mt-1 break-all">
                      {selected.actionScope}
                    </p>
                    <p className="text-[10px] text-violet-300 uppercase mt-1">
                      {selected.resourceClassification}
                    </p>
                  </div>
                  <div className="hidden md:flex items-center justify-center text-cyan-500">
                    <ArrowRight className="w-4 h-4" />
                  </div>
                  <div
                    className={`p-3 rounded-xl border ${
                      selected.effect === 'allow'
                        ? 'bg-emerald-950/40 border-emerald-500/45'
                        : 'bg-rose-950/40 border-rose-500/45'
                    }`}
                  >
                    <p className="text-[10px] font-mono-tech text-slate-300 uppercase">
                      Decision Gate
                    </p>
                    <p
                      className={`font-display text-sm font-semibold uppercase mt-1 flex items-center gap-1.5 ${
                        selected.effect === 'allow' ? 'text-emerald-300' : 'text-rose-300'
                      }`}
                    >
                      {selected.effect === 'allow' ? (
                        <CheckCircle2 className="w-4 h-4" />
                      ) : selected.effect === 'quarantine' ? (
                        <ShieldAlert className="w-4 h-4" />
                      ) : (
                        <XCircle className="w-4 h-4" />
                      )}
                      <span>{selected.effect}</span>
                    </p>
                  </div>
                </div>

                <div className="mt-4 p-3 rounded-xl bg-[#04060A] border border-slate-800 flex items-center gap-2 text-xs">
                  <Lock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="text-slate-400">Condition:</span>
                  <code className="font-mono-tech text-cyan-200">{selected.condition}</code>
                </div>
              </div>
            )}

            {/* Policy Evaluation Bench */}
            <div className="obsidian-glass rounded-2xl p-5">
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Policy Evaluation Bench
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Evaluate an agent request directly against backend RBAC & DataShadow rules.
              </p>

              <div className="mt-3 grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Agent</label>
                  <select
                    value={benchAgentId}
                    onChange={(e) => setBenchAgentId(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    {rawAgents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Resource</label>
                  <select
                    value={benchResource}
                    onChange={(e) => setBenchResource(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  >
                    {rawResources.map((r) => (
                      <option key={r.code} value={r.code}>
                        {r.code}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Action</label>
                  <select
                    value={benchAction}
                    onChange={(e) => setBenchAction(e.target.value as AllowedAction)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="read">read</option>
                    <option value="write">write</option>
                    <option value="update">update</option>
                    <option value="delete">delete</option>
                    <option value="export">export</option>
                  </select>
                </div>

                <button
                  type="button"
                  onClick={runPolicyTest}
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  {busy ? 'Evaluating...' : 'Evaluate Request'}
                </button>
              </div>

              {benchAction === 'export' && (
                <div className="mt-2.5">
                  <input
                    type="text"
                    value={benchDest}
                    onChange={(e) => setBenchDest(e.target.value)}
                    placeholder="Export destination (e.g. sec-compliance-bucket or external-host)"
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  />
                </div>
              )}

              {benchResult && (
                <div
                  className={`mt-3 p-3 rounded-lg border font-mono-tech text-xs space-y-1 ${
                    benchResult.allowed
                      ? 'bg-emerald-950/35 border-emerald-500/40 text-emerald-200'
                      : 'bg-rose-950/35 border-rose-500/40 text-rose-200'
                  }`}
                >
                  <div>
                    Verdict: {benchResult.allowed ? 'ALLOW' : 'DENY'} · Tier:{' '}
                    {benchResult.classification} · Policy: {benchResult.policy_id ?? 'NONE'}
                  </div>
                  <div className="text-[11px] opacity-90">{benchResult.reason}</div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
