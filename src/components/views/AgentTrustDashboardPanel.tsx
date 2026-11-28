import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  GitBranch,
  KeyRound,
  Lock,
  Play,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { SecurityGatewayApi, resolveApiBaseUrl } from '../../services/api';
import type {
  AgentCryptographicIdentitySummaryOut,
  AgentDelegationTrustRecordOut,
  AgentKeyRecordOut,
  AgentMessageRoutingRecordOut,
  AgentTrustAssessmentRecordOut,
  AgentTrustDecisionOut,
  AgentTrustMetricsOut,
  AgentTrustSimulationRunOut,
  AgentTrustSimulationScenarioOut,
} from '../../types/api';
import { AgentTrustGraph3D } from '../three/AgentTrustGraph3D';

interface AgentTrustDashboardPanelProps {
  adminAuthenticated: boolean;
  adminToken?: string | null;
  backendConnected: boolean;
  canCommunicateAgentTrust?: boolean;
  canDelegateAgentTrust?: boolean;
  canManageAgentKeys?: boolean;
  onRequestAdminModal?: () => void;
}

function statusTone(status: string): string {
  switch (status) {
    case 'DELIVERED':
    case 'ACTIVE':
    case 'TRUST_ESTABLISHED':
      return 'text-emerald-300';
    case 'DELIVERED_WITH_RESTRICTIONS':
    case 'TRUST_ESTABLISHED_WITH_RESTRICTIONS':
    case 'ROTATED':
      return 'text-amber-300';
    case 'REPLAY_BLOCKED':
    case 'CONFUSED_DEPUTY_BLOCKED':
    case 'PROMPT_INJECTION_BLOCKED':
    case 'DATASHADOW_BLOCKED':
    case 'TOOL_EXECUTION_DENIED':
    case 'DELEGATION_REJECTED':
    case 'REJECTED':
    case 'REVOKED':
    case 'EXPIRED':
    case 'TRUST_REVOKED':
    case 'TRUST_EXPIRED':
    case 'TRUST_REJECTED':
    case 'TRUST_VERIFICATION_FAILED':
      return 'text-rose-400';
    default:
      return 'text-slate-300';
  }
}

export const AgentTrustDashboardPanel: React.FC<
  AgentTrustDashboardPanelProps
> = ({
  adminAuthenticated,
  adminToken = null,
  backendConnected,
  canCommunicateAgentTrust = false,
  canDelegateAgentTrust = false,
  canManageAgentKeys = false,
  onRequestAdminModal,
}) => {
  const apiBase = resolveApiBaseUrl();

  const [metrics, setMetrics] = useState<AgentTrustMetricsOut | null>(null);
  const [identities, setIdentities] = useState<
    AgentCryptographicIdentitySummaryOut[]
  >([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string>('AGT-FIN-001');
  const [agentKeys, setAgentKeys] = useState<AgentKeyRecordOut[]>([]);
  const [messages, setMessages] = useState<AgentMessageRoutingRecordOut[]>([]);
  const [delegations, setDelegations] = useState<
    AgentDelegationTrustRecordOut[]
  >([]);
  const [assessments, setAssessments] = useState<
    AgentTrustAssessmentRecordOut[]
  >([]);
  const [scenarios, setScenarios] = useState<
    AgentTrustSimulationScenarioOut[]
  >([]);
  const [selectedMessageId, setSelectedMessageId] = useState<string | null>(
    null
  );

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [lastSimRun, setLastSimRun] =
    useState<AgentTrustSimulationRunOut | null>(null);

  // Send signed message workbench
  const [senderAgentId, setSenderAgentId] = useState('AGT-RES-001');
  const [receiverAgentId, setReceiverAgentId] = useState('AGT-OPS-001');
  const [messageType, setMessageType] = useState('TASK_REQUEST');
  const [delegationRef, setDelegationRef] = useState('');
  const [targetResource, setTargetResource] = useState('');
  const [payloadText, setPayloadText] = useState(
    '{"task": "sync_telemetry_summary", "window": "15m"}'
  );

  // Delegation creation workbench
  const [delegParentId, setDelegParentId] = useState('AGT-FIN-001');
  const [delegChildId, setDelegChildId] = useState('AGT-RES-001');
  const [delegResource, setDelegResource] = useState('FINANCIAL_DB');
  const [delegClass, setDelegClass] = useState('CONFIDENTIAL');
  const [delegActions, setDelegActions] = useState('read,send_message');
  const [delegPurpose, setDelegPurpose] = useState(
    'Scoped quarterly variance verification'
  );

  const loadData = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      const [mRes, iRes, hRes, dRes, aRes, cRes] = await Promise.all([
        SecurityGatewayApi.getAgentTrustMetrics(apiBase, adminToken),
        SecurityGatewayApi.listAgentTrustIdentities(apiBase, adminToken),
        SecurityGatewayApi.listAgentTrustMessageHistory(
          apiBase,
          adminToken,
          40
        ),
        SecurityGatewayApi.listAgentTrustDelegations(apiBase, adminToken),
        SecurityGatewayApi.listAgentTrustAssessments(apiBase, adminToken, 40),
        SecurityGatewayApi.listAgentTrustSimulationCatalog(
          apiBase,
          adminToken
        ),
      ]);
      setMetrics(mRes);
      setIdentities(iRes.agents);
      setMessages(hRes.items);
      setDelegations(dRes.items);
      setAssessments(aRes.items);
      setScenarios(cRes.scenarios);

      const activeId = iRes.agents.some((a) => a.agent_id === selectedAgentId)
        ? selectedAgentId
        : iRes.agents[0]?.agent_id;
      if (activeId) {
        const kRes = await SecurityGatewayApi.listAgentTrustKeys(
          apiBase,
          activeId,
          adminToken
        );
        setAgentKeys(kRes.keys);
      }
      if (!selectedMessageId && hRes.items[0]) {
        setSelectedMessageId(hRes.items[0].message_id);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load Agent-to-Agent Trust telemetry.'
      );
    } finally {
      setLoading(false);
    }
  }, [
    apiBase,
    adminAuthenticated,
    adminToken,
    backendConnected,
    selectedAgentId,
    selectedMessageId,
  ]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!backendConnected || !adminAuthenticated || !selectedAgentId) return;
    let cancelled = false;
    void SecurityGatewayApi.listAgentTrustKeys(
      apiBase,
      selectedAgentId,
      adminToken
    )
      .then((res) => {
        if (!cancelled) setAgentKeys(res.keys);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [apiBase, adminAuthenticated, adminToken, backendConnected, selectedAgentId]);

  const selectedMessage = useMemo(
    () =>
      messages.find((m) => m.message_id === selectedMessageId) ??
      messages[0] ??
      null,
    [messages, selectedMessageId]
  );

  const selectedAssessment = useMemo(() => {
    if (!selectedMessage) return assessments[0] ?? null;
    return (
      assessments.find((a) => a.assessment_id === selectedMessage.assessment_id) ??
      null
    );
  }, [assessments, selectedMessage]);

  const handleRotateKey = async (agentId: string) => {
    setBusyAction(`rotate:${agentId}`);
    setError(null);
    try {
      await SecurityGatewayApi.rotateAgentTrustKey(
        apiBase,
        agentId,
        'Operator initiated Ed25519 key rotation',
        adminToken
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevokeKey = async (agentId: string, keyId: string) => {
    setBusyAction(`revoke:${keyId}`);
    setError(null);
    try {
      await SecurityGatewayApi.revokeAgentTrustKey(
        apiBase,
        agentId,
        keyId,
        'Operator revoked cryptographic signing key',
        adminToken
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key revocation failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyAction('send');
    setError(null);
    try {
      let parsedPayload: Record<string, unknown>;
      try {
        parsedPayload = JSON.parse(payloadText) as Record<string, unknown>;
      } catch {
        setError('Message payload must be valid JSON object.');
        setBusyAction(null);
        return;
      }

      const res = await SecurityGatewayApi.sendAgentTrustMessage(
        apiBase,
        {
          sender_agent_id: senderAgentId,
          receiver_agent_id: receiverAgentId,
          message_type: messageType,
          delegation_id: delegationRef.trim() || null,
          target_resource_code: targetResource.trim() || undefined,
          payload: parsedPayload,
          is_synthetic_demo: false,
        },
        adminToken
      );
      setSelectedMessageId(res.routing_record.message_id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Message transmission rejected.'
      );
      await loadData();
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateDelegation = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyAction('create-delegation');
    setError(null);
    try {
      const actions = delegActions
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const resources = delegResource
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);
      await SecurityGatewayApi.createAgentTrustDelegation(
        apiBase,
        {
          parent_agent_id: delegParentId,
          child_agent_id: delegChildId,
          permitted_actions: actions,
          resource_scope: resources,
          data_classification_scope: [delegClass],
          purpose: delegPurpose,
          ttl_minutes: 30,
        },
        adminToken
      );
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Delegation creation rejected.'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevokeDelegation = async (delegationId: string) => {
    setBusyAction(`revoke-dlg:${delegationId}`);
    setError(null);
    try {
      await SecurityGatewayApi.revokeAgentTrustDelegation(
        apiBase,
        delegationId,
        'Operator cascade revocation from console',
        adminToken
      );
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Delegation revocation failed.'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunSimulation = async (scenarioId: string) => {
    setBusyAction(`sim:${scenarioId}`);
    setError(null);
    try {
      const run = await SecurityGatewayApi.runAgentTrustSimulation(
        apiBase,
        scenarioId,
        adminToken
      );
      setLastSimRun(run);
      setSelectedMessageId(run.routing_record.message_id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Simulation execution failed.'
      );
    } finally {
      setBusyAction(null);
    }
  };

  if (!backendConnected) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
        <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
        <h3 className="font-display text-base font-semibold text-slate-100">
          Agent-to-Agent Trust Engine Unavailable
        </h3>
        <p className="text-xs text-slate-400">
          Connect to the backend server to inspect Ed25519 agent identities and
          zero-trust peer routing.
        </p>
      </div>
    );
  }

  if (!adminAuthenticated) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-3">
        <Lock className="w-6 h-6 text-amber-300 mx-auto" />
        <h3 className="font-display text-base font-semibold text-slate-100">
          Authenticated Session Required
        </h3>
        <p className="text-xs text-slate-400">
          Agent cryptographic identities, delegations, and peer trust telemetry
          require RBAC authentication.
        </p>
        {onRequestAdminModal && (
          <button
            type="button"
            onClick={onRequestAdminModal}
            className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100"
          >
            Authorize Operator Session
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <p className="text-[11px] font-mono-tech uppercase tracking-wider text-cyan-400">
            Zero-Trust Agent-to-Agent Cryptography, Replay & Delegation
          </p>
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Peer Cryptographic Identity & Anti-Confused-Deputy Mesh
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            {metrics?.storage_boundary_disclaimer ??
              'Ed25519 private signing keys are isolated strictly in backend process-local RAM. Replay protection is enforced atomically in process-local RAM.'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-200 flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Mesh</span>
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="obsidian-glass rounded-2xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Active Ed25519 Keys
          </p>
          <p className="font-display text-2xl font-semibold text-cyan-300 mt-1 tabular-nums">
            {metrics?.totals.active_keys ?? 0}
          </p>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics?.totals.rotated_keys ?? 0} rotated ·{' '}
            {metrics?.totals.revoked_keys ?? 0} revoked
          </p>
        </div>

        <div className="obsidian-glass rounded-2xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Verified Deliveries
          </p>
          <p className="font-display text-2xl font-semibold text-emerald-300 mt-1 tabular-nums">
            {metrics?.totals.delivered_messages ?? 0}
          </p>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics?.totals.observed_messages ?? 0} live ·{' '}
            {metrics?.totals.synthetic_messages ?? 0} demo
          </p>
        </div>

        <div className="obsidian-glass rounded-2xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Blocked Threats & Replays
          </p>
          <p className="font-display text-2xl font-semibold text-rose-400 mt-1 tabular-nums">
            {metrics?.totals.rejected_messages ?? 0}
          </p>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics?.totals.replay_blocked_messages ?? 0} replay ·{' '}
            {metrics?.totals.confused_deputy_blocked ?? 0} confused-deputy
          </p>
        </div>

        <div className="obsidian-glass rounded-2xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Bounded Delegations
          </p>
          <p className="font-display text-2xl font-semibold text-slate-100 mt-1 tabular-nums">
            {metrics?.totals.active_delegations ?? 0}
          </p>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics?.totals.revoked_delegations ?? 0} revoked ·{' '}
            {metrics?.replay_scope ?? 'PROCESS_LOCAL_RAM'}
          </p>
        </div>
      </div>

      {/* 3D Relationship Graph + Scope Boundary Disclosure */}
      <div className="obsidian-glass rounded-2xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-100">
              Agent-to-Agent Trust Topology & Corridor State
            </h3>
            <p className="text-xs text-slate-400">
              Click any agent sphere to inspect its Ed25519 key history. Corridors
              reflect live and synthetic verification outcomes.
            </p>
          </div>
          <span className="font-mono-tech text-[11px] uppercase text-slate-400">
            Scope: {metrics?.storage_boundary ?? 'PROCESS_LOCAL_KEY_STORAGE'}
          </span>
        </div>

        <AgentTrustGraph3D
          identities={identities}
          messages={messages}
          selectedAgentId={selectedAgentId}
          onSelectAgent={(id) => setSelectedAgentId(id)}
        />
      </div>

      {/* Cryptographic Identities & Key Lifecycle */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              <span>Agent Cryptographic Identities (Ed25519)</span>
            </h3>
            <span className="text-[11px] font-mono-tech uppercase text-slate-500">
              Private Keys Never Exposed
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-left">
                  <th className="py-2 pr-3 font-medium">Agent</th>
                  <th className="py-2 px-2 font-medium">Active Key</th>
                  <th className="py-2 px-2 font-medium">Fingerprint (SHA-256)</th>
                  <th className="py-2 px-2 font-medium">Status</th>
                  <th className="py-2 pl-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {identities.map((id) => (
                  <tr
                    key={id.agent_id}
                    onClick={() => setSelectedAgentId(id.agent_id)}
                    className={`cursor-pointer hover:bg-slate-900/50 ${
                      selectedAgentId === id.agent_id ? 'bg-slate-900/70' : ''
                    }`}
                  >
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <div className="font-mono-tech text-slate-100">
                        {id.agent_id}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {id.agent_name}
                      </div>
                    </td>
                    <td className="py-2.5 px-2 font-mono-tech text-slate-300 tabular-nums whitespace-nowrap">
                      {id.active_key_id ? `${id.active_key_id} (v${id.active_key_version})` : 'NONE'}
                    </td>
                    <td className="py-2.5 px-2 font-mono-tech text-[11px] text-slate-400 tabular-nums">
                      {id.active_public_key_fingerprint
                        ? `${id.active_public_key_fingerprint.slice(0, 18)}…`
                        : '—'}
                    </td>
                    <td
                      className={`py-2.5 px-2 font-mono-tech text-[11px] uppercase whitespace-nowrap ${statusTone(
                        id.active_key_status
                      )}`}
                    >
                      {id.active_key_status}
                    </td>
                    <td
                      className="py-2.5 pl-2 text-right whitespace-nowrap space-x-2"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {canManageAgentKeys && id.agent_status === 'ACTIVE' && (
                        <button
                          type="button"
                          disabled={busyAction === `rotate:${id.agent_id}`}
                          onClick={() => void handleRotateKey(id.agent_id)}
                          className="px-2.5 py-1 rounded border border-cyan-500/40 bg-cyan-500/15 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                        >
                          Rotate
                        </button>
                      )}
                      {canManageAgentKeys && id.active_key_id && (
                        <button
                          type="button"
                          disabled={busyAction === `revoke:${id.active_key_id}`}
                          onClick={() =>
                            void handleRevokeKey(id.agent_id, id.active_key_id!)
                          }
                          className="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/15 text-[11px] text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected Agent Key Version Log */}
        <div className="xl:col-span-5 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100">
              Key Lifecycle Ledger · {selectedAgentId}
            </h3>
            <span className="font-mono-tech text-[11px] text-slate-500 tabular-nums">
              {agentKeys.length} versions
            </span>
          </div>
          <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
            {agentKeys.map((k) => (
              <div
                key={k.key_id}
                className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono-tech text-slate-200 tabular-nums">
                    {k.key_id} · v{k.key_version}
                  </span>
                  <span
                    className={`font-mono-tech text-[11px] uppercase ${statusTone(
                      k.status
                    )}`}
                  >
                    {k.status}
                  </span>
                </div>
                <p className="font-mono-tech text-[10px] text-slate-400 break-all">
                  SHA-256: {k.public_key_fingerprint}
                </p>
                <p className="text-[11px] text-slate-500 tabular-nums">
                  Created {new Date(k.created_at).toLocaleString()} · Expires{' '}
                  {new Date(k.expires_at).toLocaleDateString()}
                </p>
                {k.revocation_reason && (
                  <p className="text-[11px] text-rose-300">
                    Revoked: {k.revocation_reason}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Interactive Signed Message Workbench & Delegation Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <form
          onSubmit={(e) => void handleSendMessage(e)}
          className="xl:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
              <Send className="w-4 h-4 text-cyan-400" />
              <span>Send Signed Peer Message (tf-a2a-v1)</span>
            </h3>
            <span className="text-[11px] font-mono-tech uppercase text-slate-500">
              13-Step Fail-Closed Router
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400">Sender Agent</span>
              <select
                value={senderAgentId}
                onChange={(e) => setSenderAgentId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                {identities.map((i) => (
                  <option key={i.agent_id} value={i.agent_id}>
                    {i.agent_id} ({i.agent_role})
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400">Receiver Agent</span>
              <select
                value={receiverAgentId}
                onChange={(e) => setReceiverAgentId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                {identities.map((i) => (
                  <option key={i.agent_id} value={i.agent_id}>
                    {i.agent_id} ({i.agent_role})
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400">Message Type</span>
              <select
                value={messageType}
                onChange={(e) => setMessageType(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                <option value="TASK_REQUEST">TASK_REQUEST</option>
                <option value="DELEGATED_TASK">DELEGATED_TASK</option>
                <option value="DATA_TRANSFER">DATA_TRANSFER</option>
                <option value="TOOL_HANDOFF">TOOL_HANDOFF</option>
                <option value="STATUS_REPORT">STATUS_REPORT</option>
              </select>
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400">Delegation ID (optional)</span>
              <input
                type="text"
                value={delegationRef}
                onChange={(e) => setDelegationRef(e.target.value)}
                placeholder="ADLG-..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono-tech text-slate-200"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400">Target Resource (optional)</span>
              <input
                type="text"
                value={targetResource}
                onChange={(e) => setTargetResource(e.target.value)}
                placeholder="PUBLIC_REPORTS / FINANCIAL_DB"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono-tech text-slate-200"
              />
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-400">JSON Payload</span>
            <textarea
              rows={3}
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-tech text-[11px] text-slate-200"
            />
          </label>

          <button
            type="submit"
            disabled={!canCommunicateAgentTrust || busyAction === 'send'}
            className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 disabled:opacity-50 whitespace-nowrap"
          >
            {busyAction === 'send'
              ? 'Signing & Routing...'
              : 'Sign with Backend Ed25519 & Route'}
          </button>
        </form>

        {/* Bounded Delegation Creator */}
        <form
          onSubmit={(e) => void handleCreateDelegation(e)}
          className="xl:col-span-6 obsidian-glass rounded-2xl p-5 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-cyan-400" />
              <span>Create Bounded Delegation</span>
            </h3>
            <span className="text-[11px] font-mono-tech uppercase text-slate-500">
              Narrowing-Only Policy
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400">Parent Delegator</span>
              <select
                value={delegParentId}
                onChange={(e) => setDelegParentId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                {identities.map((i) => (
                  <option key={i.agent_id} value={i.agent_id}>
                    {i.agent_id} ({i.agent_role})
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400">Child Delegate</span>
              <select
                value={delegChildId}
                onChange={(e) => setDelegChildId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                {identities.map((i) => (
                  <option key={i.agent_id} value={i.agent_id}>
                    {i.agent_id} ({i.agent_role})
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400">Resources (comma-sep)</span>
              <input
                type="text"
                value={delegResource}
                onChange={(e) => setDelegResource(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono-tech text-slate-200"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400">Max Classification</span>
              <select
                value={delegClass}
                onChange={(e) => setDelegClass(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
              >
                <option value="PUBLIC">PUBLIC</option>
                <option value="INTERNAL">INTERNAL</option>
                <option value="CONFIDENTIAL">CONFIDENTIAL</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-400">Actions</span>
              <input
                type="text"
                value={delegActions}
                onChange={(e) => setDelegActions(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono-tech text-slate-200"
              />
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-400">Delegation Purpose</span>
            <input
              type="text"
              value={delegPurpose}
              onChange={(e) => setDelegPurpose(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
            />
          </label>

          <button
            type="submit"
            disabled={
              !canDelegateAgentTrust || busyAction === 'create-delegation'
            }
            className="px-4 py-2 rounded-lg bg-emerald-500/20 border border-emerald-400/50 hover:bg-emerald-500/30 text-xs font-semibold text-emerald-100 disabled:opacity-50 whitespace-nowrap"
          >
            {busyAction === 'create-delegation'
              ? 'Issuing...'
              : 'Issue Least-Privilege Delegation'}
          </button>
        </form>
      </div>

      {/* Scenarios A-J Synthetic Attack Runner */}
      <div className="obsidian-glass rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-100">
              Controlled Cross-Agent Attack Scenarios (A–J)
            </h3>
            <p className="text-xs text-slate-400">
              Reproducible synthetic simulations exercising real Ed25519 signing,
              replay protection, delegation bounds, confused-deputy checks,
              Prompt Guard, DATASHADOW, and Tool Gateway.
            </p>
          </div>
          {lastSimRun && (
            <span
              className={`font-mono-tech text-xs ${
                lastSimRun.expectation_matched
                  ? 'text-emerald-300'
                  : 'text-rose-400'
              }`}
            >
              Last Run ({lastSimRun.scenario_id}): {lastSimRun.observed_status} /{' '}
              {lastSimRun.observed_trust_decision}
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
          {scenarios.map((sc) => (
            <div
              key={sc.scenario_id}
              className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 flex flex-col justify-between gap-2.5"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[10px] font-mono-tech uppercase text-cyan-400">
                  <span>{sc.label}</span>
                  <span className="text-rose-300">{sc.expected_status}</span>
                </div>
                <p className="text-xs font-semibold text-slate-100">
                  {sc.title}
                </p>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {sc.description}
                </p>
              </div>
              <button
                type="button"
                disabled={
                  !canCommunicateAgentTrust ||
                  busyAction === `sim:${sc.scenario_id}`
                }
                onClick={() => void handleRunSimulation(sc.scenario_id)}
                className="w-full py-1.5 px-2.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-400/50 text-[11px] font-medium text-slate-200 flex items-center justify-center gap-1.5 disabled:opacity-50"
              >
                <Play className="w-3 h-3 text-cyan-400" />
                <span>
                  {busyAction === `sim:${sc.scenario_id}`
                    ? 'Running...'
                    : 'Run Scenario'}
                </span>
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* History + 12-Factor Trust Assessment Inspector + Delegations */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100">
              Verified, Blocked & Replayed Message Feed
            </h3>
            <span className="font-mono-tech text-xs text-slate-500 tabular-nums">
              {messages.length} records
            </span>
          </div>

          <div className="overflow-x-auto max-h-[360px] overflow-y-auto">
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-left">
                  <th className="py-2 pr-2 font-medium">Corridor</th>
                  <th className="py-2 px-2 font-medium">Status</th>
                  <th className="py-2 px-2 font-medium">Trust</th>
                  <th className="py-2 px-2 font-medium">Replay</th>
                  <th className="py-2 pl-2 font-medium">Provenance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {messages.map((m) => (
                  <tr
                    key={m.routing_id}
                    onClick={() => setSelectedMessageId(m.message_id)}
                    className={`cursor-pointer hover:bg-slate-900/50 ${
                      selectedMessage?.message_id === m.message_id
                        ? 'bg-slate-900/70'
                        : ''
                    }`}
                  >
                    <td className="py-2 pr-2 whitespace-nowrap">
                      <div className="font-mono-tech text-slate-100">
                        {m.sender_agent_id} → {m.receiver_agent_id}
                      </div>
                      <div className="text-[10px] font-mono-tech text-slate-500">
                        {m.message_id} · {m.message_type}
                      </div>
                    </td>
                    <td
                      className={`py-2 px-2 font-mono-tech text-[11px] whitespace-nowrap ${statusTone(
                        m.status
                      )}`}
                    >
                      {m.status}
                    </td>
                    <td className="py-2 px-2 font-mono-tech tabular-nums text-slate-200 whitespace-nowrap">
                      {m.trust_score}/100
                    </td>
                    <td className="py-2 px-2 font-mono-tech text-[10px] text-slate-400 whitespace-nowrap">
                      {m.replay_outcome}
                    </td>
                    <td className="py-2 pl-2 font-mono-tech text-[10px] text-slate-400 whitespace-nowrap">
                      {m.is_synthetic_demo ? 'SYNTHETIC' : 'OBSERVED'}
                    </td>
                  </tr>
                ))}
                {messages.length === 0 && (
                  <tr>
                    <td
                      colSpan={5}
                      className="py-6 text-center text-slate-500 text-xs"
                    >
                      No agent-to-agent messages recorded yet. Send a signed
                      message or run Scenarios A–J above.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* 12-Factor Trust & Cross-Module Evidence Inspector */}
        <div className="xl:col-span-5 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>12-Factor Trust Breakdown</span>
            </h3>
            {selectedAssessment && (
              <span
                className={`font-mono-tech text-xs tabular-nums ${statusTone(
                  selectedAssessment.decision
                )}`}
              >
                {selectedAssessment.decision} ({selectedAssessment.trust_score})
              </span>
            )}
          </div>

          {selectedAssessment && selectedMessage ? (
            <div className="space-y-3 text-xs">
              <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 space-y-1">
                <p className="font-mono-tech text-[11px] text-slate-300">
                  Msg: {selectedMessage.message_id} · Reason:{' '}
                  <span className="text-slate-100">{selectedMessage.reason}</span>
                </p>
                <p className="font-mono-tech text-[10px] text-slate-500 break-all">
                  PROOFLOOP Digest: {selectedMessage.proofloop_digest}
                </p>
                <p className="font-mono-tech text-[10px] text-slate-500">
                  Audit: {selectedMessage.audit_record_id ?? '—'} · ORACLE:{' '}
                  {selectedMessage.oracle_evidence_id ?? '—'} · PHANTOMNET:{' '}
                  {selectedMessage.phantom_incident_id ?? 'NONE'}
                </p>
                <p className="text-[10px] text-slate-500">
                  Basis: {selectedAssessment.assessment_basis} · Hard Denial:{' '}
                  {selectedAssessment.hard_denial_triggered ? 'YES' : 'NO'}
                </p>
              </div>

              <div className="space-y-1.5 max-h-[240px] overflow-y-auto pr-1">
                {selectedAssessment.factor_breakdown.map((f) => (
                  <div
                    key={f.factor_id}
                    className="flex items-start justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/40 px-2.5 py-1.5"
                  >
                    <div>
                      <div className="font-medium text-slate-200">
                        {f.label}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {f.detail}
                      </div>
                    </div>
                    <span
                      className={`font-mono-tech text-[10px] uppercase shrink-0 ${
                        f.passed ? 'text-emerald-300' : 'text-rose-400'
                      }`}
                    >
                      {f.passed ? 'PASS' : f.hard_fail ? 'HARD FAIL' : 'WARN'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Select a message record to inspect all 12 trust factors and
              cryptographic evidence digests.
            </p>
          )}
        </div>
      </div>

      {/* Active & Revoked Delegations List */}
      <div className="obsidian-glass rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-base font-semibold text-slate-100">
            Delegation Trust Chains & Cascading Revocation
          </h3>
          <span className="font-mono-tech text-xs text-slate-500 tabular-nums">
            {delegations.length} delegation records
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 text-left">
                <th className="py-2 pr-3 font-medium">Delegation ID</th>
                <th className="py-2 px-2 font-medium">Chain</th>
                <th className="py-2 px-2 font-medium">Resources & Actions</th>
                <th className="py-2 px-2 font-medium">Depth</th>
                <th className="py-2 px-2 font-medium">Status</th>
                <th className="py-2 pl-2 text-right font-medium">Control</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {delegations.map((d) => (
                <tr key={d.delegation_id} className="hover:bg-slate-900/40">
                  <td className="py-2 pr-3 font-mono-tech text-slate-200 whitespace-nowrap">
                    {d.delegation_id}
                  </td>
                  <td className="py-2 px-2 font-mono-tech text-slate-300 whitespace-nowrap">
                    {d.parent_agent_id} → {d.child_agent_id}
                  </td>
                  <td className="py-2 px-2 text-slate-400">
                    {d.resource_scope.join(', ')} [{d.permitted_actions.join(', ')}] ·{' '}
                    {d.data_classification_scope.join('/')}
                  </td>
                  <td className="py-2 px-2 font-mono-tech tabular-nums text-slate-300 whitespace-nowrap">
                    {d.depth}/{d.max_delegation_depth}
                  </td>
                  <td
                    className={`py-2 px-2 font-mono-tech text-[11px] uppercase whitespace-nowrap ${statusTone(
                      d.status
                    )}`}
                  >
                    {d.status}
                  </td>
                  <td className="py-2 pl-2 text-right whitespace-nowrap">
                    {canDelegateAgentTrust && d.status === 'ACTIVE' && (
                      <button
                        type="button"
                        disabled={busyAction === `revoke-dlg:${d.delegation_id}`}
                        onClick={() =>
                          void handleRevokeDelegation(d.delegation_id)
                        }
                        className="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/15 text-[11px] text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                      >
                        Cascade Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {delegations.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-5 text-center text-slate-500">
                    No active or historical delegations created yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
