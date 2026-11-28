import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Fingerprint,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  XCircle,
} from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import {
  AgentOut,
  AgentRuntimeToolCatalogOut,
  AllowedAction,
  BackendAgentRole,
  CredentialIssuedResponse,
  CredentialPublicOut,
  DelegationOut,
  ResourceOut,
} from '../../types/api';
import { AutonomousAgent } from '../../types/nexus';

interface IdentityCoreViewProps {
  agents: AutonomousAgent[];
  rawAgents: AgentOut[];
  rawResources: ResourceOut[];
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  onRequestAdminModal: () => void;
  onRefreshBackend: () => Promise<void>;
  onRevokeAgent: (agentId: string) => void;
  onRestoreAgent: (agentId: string) => void;
}

export const IdentityCoreView: React.FC<IdentityCoreViewProps> = ({
  agents,
  rawAgents,
  rawResources,
  apiBaseUrl,
  adminToken,
  backendConnected,
  onRequestAdminModal,
  onRefreshBackend,
  onRevokeAgent,
  onRestoreAgent,
}) => {
  const [selectedId, setSelectedId] = useState<string>(agents[0]?.id ?? '');
  const agent = agents.find((a) => a.id === selectedId) ?? agents[0];
  const rawAgent = rawAgents.find((a) => a.id === agent?.id) ?? null;

  // Backend metadata state for selected agent
  const [credentials, setCredentials] = useState<CredentialPublicOut[]>([]);
  const [delegations, setDelegations] = useState<DelegationOut[]>([]);
  const [issuedSecret, setIssuedSecret] = useState<CredentialIssuedResponse | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [toolCatalog, setToolCatalog] = useState<AgentRuntimeToolCatalogOut | null>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; text: string } | null>(
    null
  );

  // Register Agent drawer
  const [showRegister, setShowRegister] = useState(false);
  const [regName, setRegName] = useState('');
  const [regType, setRegType] = useState('Autonomous');
  const [regRole, setRegRole] = useState<BackendAgentRole>('Research');
  const [regDesc, setRegDesc] = useState('');

  // Assign Permission form
  const [permCode, setPermCode] = useState('reports.read');
  const [permTarget, setPermTarget] = useState('PUBLIC_REPORTS');
  const [permAction, setPermAction] = useState<AllowedAction>('read');
  const [permDelegable, setPermDelegable] = useState(false);

  // Bounded Delegation form
  const [childAgentId, setChildAgentId] = useState('');
  const [delegPermId, setDelegPermId] = useState('');
  const [delegScope, setDelegScope] = useState('PUBLIC_REPORTS:read');
  const [delegHours, setDelegHours] = useState(24);

  const loadAgentDetails = useCallback(async () => {
    if (!agent || !backendConnected || !adminToken) {
      setCredentials([]);
      setDelegations([]);
      setToolCatalog(null);
      return;
    }
    try {
      const [creds, dlgs, toolsRes] = await Promise.all([
        trustfabricApi.listCredentials(apiBaseUrl, agent.id, adminToken),
        trustfabricApi.listDelegations(apiBaseUrl, agent.id, adminToken),
        trustfabricApi.getAgentRuntimeTools(apiBaseUrl, adminToken).catch(() => null),
      ]);
      setCredentials(creds);
      setDelegations(dlgs);
      setToolCatalog(toolsRes);
    } catch {
      // Handled gracefully if offline or newly switching
    }
  }, [agent?.id, apiBaseUrl, adminToken, backendConnected]);

  useEffect(() => {
    setIssuedSecret(null);
    loadAgentDetails();
  }, [loadAgentDetails]);

  useEffect(() => {
    if (rawResources.length > 0 && !rawResources.some((r) => r.code === permTarget)) {
      setPermTarget(rawResources[0].code);
    }
  }, [rawResources, permTarget]);

  const otherAgents = useMemo(
    () => agents.filter((a) => a.id !== agent?.id),
    [agents, agent?.id]
  );

  const delegablePerms = useMemo(
    () => (rawAgent?.permissions ?? []).filter((p) => p.status === 'ACTIVE' && p.delegable),
    [rawAgent]
  );

  useEffect(() => {
    if (otherAgents.length > 0 && !otherAgents.some((a) => a.id === childAgentId)) {
      setChildAgentId(otherAgents[0].id);
    }
  }, [otherAgents, childAgentId]);

  useEffect(() => {
    if (delegablePerms.length > 0 && !delegablePerms.some((p) => p.id === delegPermId)) {
      setDelegPermId(delegablePerms[0].id);
    }
  }, [delegablePerms, delegPermId]);

  const ensureAdmin = (): boolean => {
    if (!backendConnected) {
      setFeedback({
        type: 'error',
        text: 'Security Gateway is offline (read-only mode). Credential and identity mutations require a live, authenticated backend.',
      });
      return false;
    }
    if (!adminToken) {
      onRequestAdminModal();
      setFeedback({
        type: 'error',
        text: 'Unlock Administrator session to perform DELEGATE ZERO mutations.',
      });
      return false;
    }
    return true;
  };

  const handleRegisterAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!regName.trim() || !ensureAdmin()) return;
    setBusyAction('register');
    setFeedback(null);
    try {
      const created = await trustfabricApi.registerAgent(
        apiBaseUrl,
        {
          name: regName.trim(),
          agent_type: regType.trim() || 'Autonomous',
          role: regRole,
          description: regDesc.trim(),
        },
        adminToken
      );
      setRegName('');
      setRegDesc('');
      setShowRegister(false);
      await onRefreshBackend();
      setSelectedId(created.id);
      setFeedback({ type: 'success', text: `Registered ${created.name} (${created.id}).` });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Agent registration failed.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleIssueCredential = async () => {
    if (!agent || !ensureAdmin()) return;
    setBusyAction('issue');
    setFeedback(null);
    try {
      const issued = await trustfabricApi.issueCredential(apiBaseUrl, agent.id, 30, adminToken);
      setIssuedSecret(issued);
      await Promise.all([loadAgentDetails(), onRefreshBackend()]);
      setFeedback({
        type: 'success',
        text: `Issued credential ${issued.credential.id}. Copy the raw secret now — it will never be shown again.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to issue credential.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRotateCredential = async () => {
    if (!agent || !ensureAdmin()) return;
    setBusyAction('rotate');
    setFeedback(null);
    try {
      const rotated = await trustfabricApi.rotateCredentials(apiBaseUrl, agent.id, 30, adminToken);
      setIssuedSecret(rotated);
      await Promise.all([loadAgentDetails(), onRefreshBackend()]);
      setFeedback({
        type: 'success',
        text: `Rotated credentials for ${agent.name}; prior active secrets revoked.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to rotate credentials.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevokeCredential = async (credId: string) => {
    if (!agent || !ensureAdmin()) return;
    setBusyAction(`rev-${credId}`);
    setFeedback(null);
    try {
      await trustfabricApi.revokeCredential(
        apiBaseUrl,
        agent.id,
        credId,
        'Revoked via DELEGATE ZERO Lab',
        adminToken
      );
      await Promise.all([loadAgentDetails(), onRefreshBackend()]);
      setFeedback({ type: 'success', text: `Credential ${credId} revoked.` });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to revoke credential.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSoftDeleteAgent = async () => {
    if (!agent || !ensureAdmin()) return;
    setBusyAction('delete-agent');
    setFeedback(null);
    try {
      await trustfabricApi.deactivateAgent(apiBaseUrl, agent.id, adminToken);
      await Promise.all([loadAgentDetails(), onRefreshBackend()]);
      setFeedback({
        type: 'success',
        text: `Agent ${agent.id} deactivated and all credentials revoked.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to deactivate agent.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAssignPermission = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!agent || !permCode.trim() || !ensureAdmin()) return;
    setBusyAction('assign-perm');
    setFeedback(null);
    try {
      await trustfabricApi.assignPermission(
        apiBaseUrl,
        agent.id,
        {
          permission_code: permCode.trim(),
          resource_target: permTarget,
          action: permAction,
          delegable: permDelegable,
        },
        adminToken
      );
      await onRefreshBackend();
      setFeedback({
        type: 'success',
        text: `Assigned ${permCode} (${permAction} on ${permTarget}) to ${agent.name}.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to assign permission.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevokePermission = async (permId: string) => {
    if (!agent || !ensureAdmin()) return;
    setBusyAction(`perm-${permId}`);
    setFeedback(null);
    try {
      await trustfabricApi.revokePermission(apiBaseUrl, agent.id, permId, adminToken);
      await onRefreshBackend();
      setFeedback({
        type: 'success',
        text: `Revoked permission ${permId} (including cascaded delegations).`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to revoke permission.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateDelegation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!agent || !childAgentId || !delegPermId || !ensureAdmin()) return;
    setBusyAction('delegate');
    setFeedback(null);
    try {
      await trustfabricApi.delegatePermissions(
        apiBaseUrl,
        agent.id,
        {
          child_agent_id: childAgentId,
          permission_ids: [delegPermId],
          scope: delegScope.trim() || 'bounded-delegation',
          expires_in_hours: delegHours,
        },
        adminToken
      );
      await Promise.all([loadAgentDetails(), onRefreshBackend()]);
      setFeedback({
        type: 'success',
        text: `Delegated bounded permission from ${agent.id} to ${childAgentId}.`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err instanceof Error ? err.message : 'Delegation rejected.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const copySecret = async () => {
    if (!issuedSecret) return;
    try {
      await navigator.clipboard.writeText(issuedSecret.raw_secret);
      setCopiedSecret(true);
      window.setTimeout(() => setCopiedSecret(false), 1800);
    } catch {
      // Clipboard blocked in some iframe contexts
    }
  };

  const fingerprintArcs = useMemo(() => {
    const seedStr = agent?.publicKeyFingerprint ?? 'trustfabric';
    const rings = [];
    for (let r = 0; r < 6; r++) {
      const radius = 26 + r * 14;
      const segments = 3 + (r % 3);
      for (let s = 0; s < segments; s++) {
        const charCode = seedStr.charCodeAt((r * 7 + s * 3) % seedStr.length);
        const startAngle = ((charCode * 17 + s * 95) % 360) * (Math.PI / 180);
        const arcLen = (0.45 + (charCode % 10) / 15) * Math.PI;
        const endAngle = startAngle + arcLen;
        const x1 = 120 + radius * Math.cos(startAngle);
        const y1 = 120 + radius * Math.sin(startAngle);
        const x2 = 120 + radius * Math.cos(endAngle);
        const y2 = 120 + radius * Math.sin(endAngle);
        const largeArc = arcLen > Math.PI ? 1 : 0;
        rings.push({
          id: `${r}-${s}`,
          d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} A ${radius} ${radius} 0 ${largeArc} 1 ${x2.toFixed(
            1
          )} ${y2.toFixed(1)}`,
          opacity: 0.35 + (r / 6) * 0.55,
          strokeWidth: r === 5 ? 2 : 1.5,
        });
      }
    }
    return rings;
  }, [agent?.publicKeyFingerprint]);

  const delegationChain = useMemo(() => {
    if (!agent) return [];
    const nodes = [
      { level: 'L0 · Root Authority', label: 'TrustFabric HSM Root', verified: true },
    ];
    if (agent.delegationDepth >= 1) {
      nodes.push({
        level: 'L1 · Enterprise Principal',
        label: agent.delegator,
        verified: agent.status !== 'quarantined',
      });
    }
    nodes.push({
      level: `L${agent.delegationDepth} · Active Identity`,
      label: `${agent.name} (${agent.id})`,
      verified: agent.status === 'trusted' || agent.status === 'elevated',
    });
    return nodes;
  }, [agent]);

  if (!agent) return null;

  const isRevoked = agent.status === 'quarantined';

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Laboratory Header & Agent Switcher */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-xs font-mono-tech text-cyan-400 uppercase tracking-wider">
                Delegate Zero · Cryptographic Identity & Access Laboratory
              </p>
              <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
                Identity Core & Delegation Boundaries
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {backendConnected && (
                <button
                  type="button"
                  onClick={onRequestAdminModal}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors flex items-center gap-1.5 ${
                    adminToken
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      : 'bg-amber-500/15 border-amber-500/40 text-amber-200 hover:bg-amber-500/25'
                  }`}
                >
                  {adminToken ? <Unlock className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
                  <span>{adminToken ? 'Admin Unlocked' : 'Unlock Admin'}</span>
                </button>
              )}

              {backendConnected && (
                <button
                  type="button"
                  onClick={() => setShowRegister((v) => !v)}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-400/45 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors flex items-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{showRegister ? 'Close Registration' : 'Register Agent'}</span>
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {agents.map((a) => (
              <button
                key={a.id}
                type="button"
                onClick={() => setSelectedId(a.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  a.id === agent.id
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/50'
                    : 'bg-slate-900/70 text-slate-400 border border-slate-800 hover:text-slate-100'
                }`}
              >
                {a.name}
              </button>
            ))}
          </div>

          {feedback && (
            <div
              className={`px-3.5 py-2.5 rounded-xl text-xs border ${
                feedback.type === 'success'
                  ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
              }`}
            >
              {feedback.text}
            </div>
          )}

          {issuedSecret && (
            <div className="p-4 rounded-xl bg-amber-950/35 border border-amber-400/50 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-amber-200">
                  One-Time Agent Credential Issued ({issuedSecret.credential.id})
                </span>
                <button
                  type="button"
                  onClick={copySecret}
                  className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-[11px] text-cyan-200 flex items-center gap-1"
                >
                  {copiedSecret ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedSecret ? 'Copied' : 'Copy Secret'}</span>
                </button>
              </div>
              <p className="font-mono-tech text-xs text-cyan-200 bg-slate-950 px-3 py-2 rounded border border-slate-800 break-all">
                {issuedSecret.raw_secret}
              </p>
              <p className="text-[11px] text-amber-200/80">{issuedSecret.warning}</p>
            </div>
          )}

          {showRegister && (
            <form
              onSubmit={handleRegisterAgent}
              className="p-4 rounded-xl bg-slate-950/85 border border-cyan-500/35 grid grid-cols-1 md:grid-cols-4 gap-3"
            >
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Agent Name</label>
                <input
                  type="text"
                  required
                  value={regName}
                  onChange={(e) => setRegName(e.target.value)}
                  placeholder="e.g. Compliance-Scanner"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Agent Type</label>
                <input
                  type="text"
                  value={regType}
                  onChange={(e) => setRegType(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Role</label>
                <select
                  value={regRole}
                  onChange={(e) => setRegRole(e.target.value as BackendAgentRole)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                >
                  <option value="Research">Research</option>
                  <option value="Finance">Finance</option>
                  <option value="HR">HR</option>
                  <option value="Customer Support">Customer Support</option>
                  <option value="Operations">Operations</option>
                  <option value="Administrator">Administrator</option>
                </select>
              </div>
              <div className="flex items-end gap-2">
                <input
                  type="text"
                  value={regDesc}
                  onChange={(e) => setRegDesc(e.target.value)}
                  placeholder="Purpose description"
                  className="flex-1 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                />
                <button
                  type="submit"
                  disabled={busyAction === 'register'}
                  className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-50 whitespace-nowrap"
                >
                  {busyAction === 'register' ? 'Saving...' : 'Create'}
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Main 3-Column Precision Laboratory Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Column 1: Cryptographic Identity Fingerprint & Credentials */}
          <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 flex flex-col">
            <div className="w-full flex items-center justify-between text-xs text-slate-400 mb-2">
              <span className="flex items-center gap-1.5">
                <Fingerprint className="w-4 h-4 text-cyan-400" />
                <span>SHA-256 Identity Matrix</span>
              </span>
              <span
                className={`font-mono-tech uppercase ${
                  isRevoked ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {rawAgent ? rawAgent.status : isRevoked ? 'Revoked' : 'Attested'}
              </span>
            </div>

            <div className="relative my-2 flex justify-center">
              <svg width="210" height="210" viewBox="0 0 240 240">
                <circle
                  cx="120"
                  cy="120"
                  r="108"
                  fill="rgba(8, 13, 24, 0.9)"
                  stroke={isRevoked ? 'rgba(244, 63, 94, 0.35)' : 'rgba(34, 211, 238, 0.22)'}
                  strokeWidth="1"
                />
                {fingerprintArcs.map((arc) => (
                  <path
                    key={arc.id}
                    d={arc.d}
                    fill="none"
                    stroke={isRevoked ? '#f43f5e' : '#22d3ee'}
                    strokeWidth={arc.strokeWidth}
                    strokeLinecap="round"
                    opacity={arc.opacity}
                  />
                ))}
                <circle
                  cx="120"
                  cy="120"
                  r="12"
                  fill={isRevoked ? 'rgba(244, 63, 94, 0.25)' : 'rgba(34, 211, 238, 0.2)'}
                  stroke={isRevoked ? '#f43f5e' : '#22d3ee'}
                  strokeWidth="1.5"
                />
              </svg>
            </div>

            <div className="text-center">
              <h2 className="font-display text-lg font-semibold text-slate-100">{agent.name}</h2>
              <p className="font-mono-tech text-[11px] text-cyan-300 mt-0.5 break-all">
                {agent.id} · {agent.did}
              </p>
            </div>

            <div className="mt-3 grid grid-cols-2 gap-2">
              {backendConnected && (
                <button
                  type="button"
                  onClick={handleIssueCredential}
                  disabled={busyAction === 'issue'}
                  className="py-2 px-3 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                >
                  {busyAction === 'issue' ? 'Issuing...' : 'Issue Credential'}
                </button>
              )}
              <button
                type="button"
                onClick={handleRotateCredential}
                disabled={busyAction === 'rotate'}
                className="py-2 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 flex items-center justify-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
                <span>Rotate Key</span>
              </button>
              {isRevoked ? (
                <button
                  type="button"
                  onClick={() => onRestoreAgent(agent.id)}
                  className="py-2 px-3 rounded-lg bg-emerald-500/15 border border-emerald-400/40 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25 flex items-center justify-center gap-1.5"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Activate</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => onRevokeAgent(agent.id)}
                  className="py-2 px-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs font-medium text-rose-300 hover:bg-rose-500/25 flex items-center justify-center gap-1.5"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Suspend</span>
                </button>
              )}
              {backendConnected && (
                <button
                  type="button"
                  onClick={handleSoftDeleteAgent}
                  disabled={busyAction === 'delete-agent'}
                  className="py-2 px-3 rounded-lg bg-slate-950 border border-slate-800 hover:border-rose-500/40 text-xs font-medium text-slate-400 hover:text-rose-300 flex items-center justify-center gap-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Deactivate</span>
                </button>
              )}
            </div>

            {backendConnected && (
              <div className="mt-4 pt-3 border-t border-slate-800/80 space-y-2">
                <p className="text-[11px] font-medium text-slate-400 uppercase">
                  Credential Metadata ({credentials.length})
                </p>
                {credentials.length === 0 ? (
                  <p className="text-xs text-slate-500">No credentials issued yet.</p>
                ) : (
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {credentials.map((c) => (
                      <div
                        key={c.id}
                        className="p-2 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <p className="font-mono-tech text-slate-200 truncate">
                            {c.key_prefix}*** · {c.id}
                          </p>
                          <p className="text-[10px] text-slate-500">
                            {c.is_active ? 'Active' : `Revoked (${c.revocation_reason ?? 'revoked'})`}
                          </p>
                        </div>
                        {c.is_active && (
                          <button
                            type="button"
                            onClick={() => handleRevokeCredential(c.id)}
                            disabled={busyAction === `rev-${c.id}`}
                            className="px-2 py-1 rounded bg-rose-500/15 border border-rose-500/35 text-[10px] text-rose-300 hover:bg-rose-500/25 shrink-0"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Column 2: Delegation Trust Graph & Bounded Delegation */}
          <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 flex flex-col">
            <h2 className="font-display text-base font-semibold text-slate-100">
              Delegation Provenance & Attenuation
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Bounded parent-to-child delegation (Cannot exceed parent scope)
            </p>

            <div className="mt-4 flex flex-col space-y-2.5">
              {delegationChain.map((node, idx) => (
                <React.Fragment key={node.level}>
                  <div
                    className={`p-3 rounded-xl border ${
                      node.verified
                        ? 'bg-slate-900/75 border-cyan-500/30'
                        : 'bg-rose-950/35 border-rose-500/45'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-[11px] text-slate-400">
                        {node.level}
                      </span>
                      {node.verified ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : (
                        <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                      )}
                    </div>
                    <p className="font-display text-sm font-semibold text-slate-100 mt-0.5">
                      {node.label}
                    </p>
                  </div>
                  {idx < delegationChain.length - 1 && (
                    <div className="flex justify-center">
                      <div className="h-3 w-px bg-gradient-to-b from-cyan-400/70 to-indigo-400/70" />
                    </div>
                  )}
                </React.Fragment>
              ))}
            </div>

            {backendConnected && (
              <form
                onSubmit={handleCreateDelegation}
                className="mt-4 pt-3 border-t border-slate-800/80 space-y-2"
              >
                <p className="text-[11px] font-medium text-slate-300">
                  Create Bounded Delegation from {agent.id}
                </p>
                {delegablePerms.length === 0 ? (
                  <p className="text-[11px] text-slate-500">
                    Grant a delegable permission in Column 3 to delegate to another agent.
                  </p>
                ) : (
                  <>
                    <div className="grid grid-cols-2 gap-2">
                      <select
                        value={childAgentId}
                        onChange={(e) => setChildAgentId(e.target.value)}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                      >
                        {otherAgents.map((oa) => (
                          <option key={oa.id} value={oa.id}>
                            {oa.name} ({oa.id})
                          </option>
                        ))}
                      </select>
                      <select
                        value={delegPermId}
                        onChange={(e) => setDelegPermId(e.target.value)}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono-tech"
                      >
                        {delegablePerms.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.permission_code} ({p.resource_target})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={delegScope}
                        onChange={(e) => setDelegScope(e.target.value)}
                        placeholder="Bounded scope"
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                      />
                      <input
                        type="number"
                        min={1}
                        max={720}
                        value={delegHours}
                        onChange={(e) => setDelegHours(Number(e.target.value) || 24)}
                        className="w-16 px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono-tech text-slate-100"
                      />
                      <button
                        type="submit"
                        disabled={busyAction === 'delegate'}
                        className="px-3 py-1.5 rounded-lg bg-indigo-500/20 border border-indigo-400/50 text-xs font-medium text-indigo-200 hover:bg-indigo-500/30 whitespace-nowrap"
                      >
                        Delegate
                      </button>
                    </div>
                  </>
                )}
              </form>
            )}

            {backendConnected && delegations.length > 0 && (
              <div className="mt-3 space-y-1.5 max-h-28 overflow-y-auto">
                {delegations.map((d) => (
                  <div
                    key={d.id}
                    className="p-2 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between text-[11px]"
                  >
                    <span className="font-mono-tech text-slate-300 truncate">
                      {d.parent_agent_id} → {d.child_agent_id} ({d.scope})
                    </span>
                    <span className={d.is_active ? 'text-emerald-400' : 'text-rose-400'}>
                      {d.is_active ? 'ACTIVE' : 'REVOKED'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Column 3: Permission Boundaries & RBAC Assignment */}
          <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 flex flex-col">
            <h2 className="font-display text-base font-semibold text-slate-100">
              Permission Boundaries & Trust Gate
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Zero-trust capability envelope enforced at Security Gateway
            </p>

            {/* Trust Level Meter */}
            <div className="mt-4 p-3.5 rounded-xl bg-slate-900/70 border border-slate-800">
              <div className="flex items-center justify-between text-xs mb-2">
                <span className="text-slate-400">Dynamic Trust Score</span>
                <span className="font-mono-tech font-semibold text-slate-100 tabular-nums">
                  {agent.trustScore} / 100
                </span>
              </div>
              <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    agent.trustScore >= 85
                      ? 'bg-cyan-400'
                      : agent.trustScore >= 60
                      ? 'bg-amber-400'
                      : 'bg-rose-500'
                  }`}
                  style={{ width: `${agent.trustScore}%` }}
                />
              </div>
            </div>

            {/* Bound Capability Scopes */}
            <div className="mt-4 flex-1">
              <p className="text-xs font-medium text-slate-300 mb-2">
                Bound Capability Scopes ({rawAgent ? rawAgent.permissions.length : agent.permissions.length})
              </p>
              <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                {rawAgent ? (
                  rawAgent.permissions.length === 0 ? (
                    <p className="text-xs text-slate-500">No permissions assigned to this agent.</p>
                  ) : (
                    rawAgent.permissions.map((perm) => (
                      <div
                        key={perm.id}
                        className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <KeyRound className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                          <div className="min-w-0">
                            <p className="font-mono-tech text-slate-200 truncate">
                              {perm.permission_code} ({perm.action})
                            </p>
                            <p className="font-mono-tech text-[10px] text-slate-400 truncate">
                              {perm.resource_target}
                              {perm.delegable ? ' · delegable' : ''}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span
                            className={`font-mono-tech text-[10px] uppercase ${
                              perm.status === 'ACTIVE' ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            {perm.status}
                          </span>
                          {perm.status === 'ACTIVE' && (
                            <button
                              type="button"
                              onClick={() => handleRevokePermission(perm.id)}
                              disabled={busyAction === `perm-${perm.id}`}
                              className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/35 text-[10px] text-rose-300 hover:bg-rose-500/25"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      </div>
                    ))
                  )
                ) : (
                  agent.permissions.map((perm) => (
                    <div
                      key={perm}
                      className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800 flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <KeyRound className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        <span className="font-mono-tech text-slate-200 truncate">{perm}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Assign New Permission Form */}
            {backendConnected && (
              <form
                onSubmit={handleAssignPermission}
                className="mt-4 pt-3 border-t border-slate-800/80 space-y-2"
              >
                <p className="text-[11px] font-medium text-slate-300">Assign Explicit Permission</p>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    required
                    value={permCode}
                    onChange={(e) => setPermCode(e.target.value)}
                    placeholder="permission_code"
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  />
                  <select
                    value={permTarget}
                    onChange={(e) => setPermTarget(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  >
                    {rawResources.map((r) => (
                      <option key={r.code} value={r.code}>
                        {r.code}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={permAction}
                    onChange={(e) => setPermAction(e.target.value as AllowedAction)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="read">read</option>
                    <option value="write">write</option>
                    <option value="update">update</option>
                    <option value="delete">delete</option>
                    <option value="export">export</option>
                  </select>
                  <label className="flex items-center gap-1.5 text-[11px] text-slate-300 flex-1">
                    <input
                      type="checkbox"
                      checked={permDelegable}
                      onChange={(e) => setPermDelegable(e.target.checked)}
                      className="accent-cyan-400"
                    />
                    <span>Delegable</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busyAction === 'assign-perm'}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-200 hover:bg-cyan-500/30 whitespace-nowrap"
                  >
                    Grant
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>

        {/* Phase C: Authorized Tool Catalog & Gateway Permission Matrix */}
        {backendConnected && (
          <div className="obsidian-glass rounded-2xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-100">
                  Authorized Tool Catalog &amp; Execution Policy Matrix
                </h2>
                <p className="text-xs text-slate-400">
                  Every tool call routes through SecureToolExecutionGateway with schema validation, DELEGATE ZERO checks, and READ_ONLY vs STATE_CHANGING controls.
                </p>
              </div>
              {toolCatalog ? (
                <div className="text-xs font-mono-tech text-slate-300 tabular-nums">
                  {toolCatalog.total} tools · {toolCatalog.readOnlyCount} READ_ONLY · {toolCatalog.stateChangingCount} STATE_CHANGING · {toolCatalog.pendingApprovals.length} pending approvals
                </div>
              ) : (
                <button
                  type="button"
                  onClick={onRequestAdminModal}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 whitespace-nowrap"
                >
                  Authenticate to View Tool Catalog
                </button>
              )}
            </div>

            {toolCatalog && (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {toolCatalog.tools.map((t) => {
                  const agentPermitted = agent ? t.allowed_agent_ids.includes(agent.id) : false;
                  const mode = t.operation_mode ?? (t.is_read_only === false ? 'STATE_CHANGING' : 'READ_ONLY');
                  return (
                    <div
                      key={t.tool_id}
                      className={`p-3 rounded-xl border text-xs space-y-1.5 ${
                        agentPermitted
                          ? 'bg-slate-950/80 border-cyan-500/35'
                          : 'bg-slate-950/60 border-slate-800'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 font-mono-tech">
                        <span className="text-slate-100 font-semibold truncate">{t.tool_id}</span>
                        <span
                          className={`text-[10px] shrink-0 ${
                            agentPermitted ? 'text-emerald-300' : 'text-slate-500'
                          }`}
                        >
                          {agentPermitted ? `ALLOWED (${agent?.id})` : 'RESTRICTED'}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 line-clamp-2">{t.description}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono-tech text-slate-400">
                        <span className={mode === 'STATE_CHANGING' ? 'text-amber-300' : 'text-cyan-300'}>
                          {mode} · {t.risk_classification}
                        </span>
                        <span>
                          {t.dual_control_required
                            ? 'DUAL_CONTROL'
                            : t.approval_requirement}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
