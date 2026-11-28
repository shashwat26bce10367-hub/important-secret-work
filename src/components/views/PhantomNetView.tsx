import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Crosshair,
  Eye,
  Lock,
  Plus,
  Radar,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Unlock,
} from 'lucide-react';
import type {
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAnomalyOut,
  ContainmentPolicyOut,
  DecoyCreateRequest,
  DecoyResourceOut,
  DecoyType,
  IncidentStatusType,
  PhantomNetAnalyticsOut,
  PhantomNetHealthOut,
  ScoringConfigOut,
  ThreatAlertOut,
  ThreatEventOut,
  ThreatIncidentDetailOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../../types/api';
import type { EnterpriseResource, ModuleId, ThreatConstellationNode } from '../../types/nexus';
import { LiveThreatObservatoryPanel } from '../visualizations/LiveThreatObservatoryPanel';
import { VirtualList } from '../common/VirtualList';

interface PhantomNetViewProps {
  threats: ThreatConstellationNode[];
  resources: EnterpriseResource[];
  backendConnected: boolean;
  adminAuthenticated: boolean;
  firestoreConnected: boolean;
  phantomHealth: PhantomNetHealthOut | null;
  decoys: DecoyResourceOut[];
  threatEvents: ThreatEventOut[];
  incidents: ThreatIncidentOut[];
  alerts: ThreatAlertOut[];
  analytics: PhantomNetAnalyticsOut | null;
  scoringConfig: ScoringConfigOut | null;
  containmentPolicy: ContainmentPolicyOut | null;
  selectedIncidentDetail: ThreatIncidentDetailOut | null;
  onSelectIncidentId: (incidentId: string) => void;
  onRequestAdminModal: () => void;
  onRefresh: () => void;
  onContainThreat: (threatId: string) => void;
  onDeployDecoy: (payload?: DecoyCreateRequest) => Promise<void>;
  onToggleDecoyStatus: (decoy: DecoyResourceOut) => Promise<void>;
  onUpdateIncident: (
    incidentId: string,
    patch: { status?: IncidentStatusType; assigned_to?: string; resolution_notes?: string }
  ) => Promise<void>;
  onContainIncident: (
    incidentId: string,
    payload: { reason: string; revoke_credentials: boolean }
  ) => Promise<void>;
  onReleaseIncident: (
    incidentId: string,
    payload: { reason: string; resolve_incident: boolean }
  ) => Promise<void>;
  onAcknowledgeAlert: (alertId: string) => Promise<void>;
  onUpdateScoringConfig: (patch: {
    window_minutes?: number;
    decay_half_life_minutes?: number;
    frequency_threshold_per_minute?: number;
  }) => Promise<void>;
  onUpdateContainmentPolicy: (patch: {
    auto_contain_on_decoy?: boolean;
    auto_contain_on_bypass?: boolean;
    auto_contain_critical_threshold?: number | null;
  }) => Promise<void>;
  unifiedEvents?: UnifiedSecurityEventOut[];
  attackRuns?: AttackSimulationRunOut[];
  behavioralAnomalies?: BehavioralAnomalyOut[];
  auditRecords?: AuditRecordOut[];
  lastSyncedAt?: string | null;
  onNavigateModule?: (mod: ModuleId) => void;
}

type PhantomTab = 'constellation' | 'observatory' | 'decoys' | 'alerts' | 'analytics';

export const PhantomNetView: React.FC<PhantomNetViewProps> = React.memo(({
  threats,
  resources,
  backendConnected,
  adminAuthenticated,
  firestoreConnected,
  phantomHealth,
  decoys,
  threatEvents,
  incidents,
  alerts,
  analytics,
  scoringConfig,
  containmentPolicy,
  selectedIncidentDetail,
  onSelectIncidentId,
  onRequestAdminModal,
  onRefresh,
  onContainThreat,
  onDeployDecoy,
  onToggleDecoyStatus,
  onUpdateIncident,
  onContainIncident,
  onReleaseIncident,
  onAcknowledgeAlert,
  onUpdateScoringConfig,
  onUpdateContainmentPolicy,
  unifiedEvents = [],
  attackRuns = [],
  behavioralAnomalies = [],
  auditRecords = [],
  lastSyncedAt = null,
  onNavigateModule,
}) => {
  const [activeTab, setActiveTab] = useState<PhantomTab>('constellation');
  const [selectedId, setSelectedId] = useState<string>(threats[0]?.id ?? '');
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  // Incident investigation form state
  const [assigneeInput, setAssigneeInput] = useState('');
  const [notesInput, setNotesInput] = useState('');
  const [statusSelect, setStatusSelect] = useState<IncidentStatusType>('INVESTIGATING');
  const [containReason, setContainReason] = useState(
    'Manual security containment executed by administrator.'
  );
  const [revokeCredsOnContain, setRevokeCredsOnContain] = useState(true);
  const [releaseReason, setReleaseReason] = useState(
    'Agent verified clean and released under supervised access.'
  );
  const [resolveOnRelease, setResolveOnRelease] = useState(true);

  // New synthetic decoy creation state
  const [showDecoyForm, setShowDecoyForm] = useState(false);
  const [decoyName, setDecoyName] = useState('');
  const [decoyCode, setDecoyCode] = useState('');
  const [decoyType, setDecoyType] = useState<DecoyType>('DECOY_DATABASE');
  const [decoyClass, setDecoyClass] = useState<'CONFIDENTIAL' | 'INTERNAL' | 'PUBLIC'>(
    'CONFIDENTIAL'
  );
  const [decoyDesc, setDecoyDesc] = useState(
    'Synthetic honeypot resource containing zero real enterprise data.'
  );

  // Scoring config form state
  const [windowMins, setWindowMins] = useState<number>(
    scoringConfig?.window_minutes ?? 60
  );
  const [decayHalfLife, setDecayHalfLife] = useState<number>(
    scoringConfig?.decay_half_life_minutes ?? 30
  );
  const [freqThreshold, setFreqThreshold] = useState<number>(
    scoringConfig?.frequency_threshold_per_minute ?? 8
  );

  useEffect(() => {
    if (scoringConfig) {
      setWindowMins(scoringConfig.window_minutes);
      setDecayHalfLife(scoringConfig.decay_half_life_minutes);
      setFreqThreshold(scoringConfig.frequency_threshold_per_minute);
    }
  }, [scoringConfig]);

  useEffect(() => {
    if (threats.length > 0 && !threats.some((t) => t.id === selectedId)) {
      setSelectedId(threats[0].id);
      if (threats[0].id.startsWith('INC-')) {
        onSelectIncidentId(threats[0].id);
      }
    }
  }, [threats, selectedId, onSelectIncidentId]);

  const selected = threats.find((t) => t.id === selectedId) ?? threats[0];
  const activeIncident: ThreatIncidentOut | undefined = incidents.find(
    (i) => i.incident_id === (selected?.id ?? '')
  );

  useEffect(() => {
    if (activeIncident) {
      setAssigneeInput(activeIncident.assigned_to || '');
      setNotesInput(activeIncident.resolution_notes || '');
      setStatusSelect(activeIncident.status);
    }
  }, [activeIncident]);

  const fallbackDecoyResources = resources.filter((r) => r.isDecoy);
  const unackCount = alerts.filter((a) => !a.acknowledged).length;

  const handleSelectNode = (id: string) => {
    setSelectedId(id);
    setActionError(null);
    setActionNotice(null);
    if (id.startsWith('INC-')) {
      onSelectIncidentId(id);
    }
  };

  const runAction = async (fn: () => Promise<void>, successMessage: string) => {
    setActionBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      await fn();
      setActionNotice(successMessage);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Operation failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleCreateDecoySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminAuthenticated) {
      onRequestAdminModal();
      return;
    }
    await runAction(
      async () => {
        await onDeployDecoy({
          decoy_name: decoyName.trim(),
          decoy_type: decoyType,
          resource_code: decoyCode.trim().toUpperCase(),
          classification: decoyClass,
          description: decoyDesc.trim(),
          status: 'ACTIVE',
          visibility_scope: 'internal-agent-discovery',
        });
        setDecoyName('');
        setDecoyCode('');
        setShowDecoyForm(false);
      },
      'Synthetic deception resource deployed to PHANTOMNET mesh.'
    );
  };

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-4">
        {/* Header */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-xs font-mono-tech text-rose-400 uppercase tracking-wider">
                PhantomNet · Threat Observatory & Deception Mesh
              </p>
              <span className="font-mono-tech text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">
                {backendConnected ? 'RUNTIME ENGINE LIVE · 15S POLL' : 'OFFLINE PREVIEW'}
              </span>
              {firestoreConnected && (
                <span className="font-mono-tech text-[10px] px-2 py-0.5 rounded bg-emerald-950/50 border border-emerald-500/35 text-emerald-300">
                  CLOUD FIRESTORE SYNC READY
                </span>
              )}
            </div>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              Threat Constellation & Incident Investigation
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-xs text-slate-400 mr-1">
              {analytics ? `${analytics.open_incidents} open incidents` : `${threats.filter((t) => !t.contained).length} active clusters`} ·{' '}
              {decoys.length > 0 ? decoys.filter((d) => d.status === 'ACTIVE').length : fallbackDecoyResources.length}{' '}
              armed decoys
            </span>
            {backendConnected && (
              <button
                type="button"
                onClick={onRefresh}
                className="p-2 rounded-lg bg-slate-900/80 border border-slate-700 text-slate-300 hover:text-white transition-colors"
                title="Refresh PHANTOMNET telemetry"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                if (!adminAuthenticated && backendConnected) {
                  onRequestAdminModal();
                  return;
                }
                setActiveTab('decoys');
                setShowDecoyForm(true);
              }}
              className="px-3.5 py-2 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs font-medium text-rose-200 hover:bg-rose-500/25 transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Crosshair className="w-3.5 h-3.5" />
              <span>Deploy Decoy Canary</span>
            </button>
          </div>
        </div>

        {/* Admin Auth Banner if backend connected but not authenticated as admin */}
        {backendConnected && !adminAuthenticated && (
          <div className="obsidian-glass rounded-xl p-4 border border-amber-500/40 bg-amber-950/20 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Lock className="w-4 h-4 text-amber-400 shrink-0" />
              <p className="text-xs text-amber-100">
                PHANTOMNET deception inventory, threat feeds, and containment controls require an
                authenticated administrator session. Engine status:{' '}
                <span className="font-mono-tech text-emerald-300">
                  {phantomHealth?.status ?? 'ACTIVE'} ({phantomHealth?.active_decoys_count ?? 3}{' '}
                  decoys armed)
                </span>
                .
              </p>
            </div>
            <button
              type="button"
              onClick={onRequestAdminModal}
              className="px-3.5 py-1.5 rounded-lg bg-amber-500/20 border border-amber-400/50 text-xs font-semibold text-amber-100 hover:bg-amber-500/30 transition-colors"
            >
              Unlock Admin Session
            </button>
          </div>
        )}

        {/* Metrics & Sub-Navigation Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 flex-1">
            <div className="obsidian-glass rounded-xl px-3.5 py-2.5">
              <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Threat Events</p>
              <p className="font-mono-tech text-lg font-semibold text-slate-100 tabular-nums">
                {analytics?.total_threat_events ?? threatEvents.length}
              </p>
            </div>
            <div className="obsidian-glass rounded-xl px-3.5 py-2.5">
              <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Open Incidents</p>
              <p className="font-mono-tech text-lg font-semibold text-rose-300 tabular-nums">
                {analytics?.open_incidents ?? incidents.filter((i) => i.status !== 'RESOLVED' && i.status !== 'FALSE_POSITIVE').length}
              </p>
            </div>
            <div className="obsidian-glass rounded-xl px-3.5 py-2.5">
              <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Contained Agents</p>
              <p className="font-mono-tech text-lg font-semibold text-amber-300 tabular-nums">
                {analytics?.contained_agents ?? 0}
              </p>
            </div>
            <div className="obsidian-glass rounded-xl px-3.5 py-2.5">
              <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Unack Alerts</p>
              <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums">
                {analytics?.unacknowledged_alerts ?? unackCount}
              </p>
            </div>
            <div className="obsidian-glass rounded-xl px-3.5 py-2.5">
              <p className="text-[10px] font-mono-tech text-slate-400 uppercase">Decoy Hits</p>
              <p className="font-mono-tech text-lg font-semibold text-rose-400 tabular-nums">
                {analytics?.total_decoy_hits ?? decoys.reduce((acc, d) => acc + d.hit_count, 0)}
              </p>
            </div>
          </div>

          <div className="obsidian-glass rounded-xl p-1 flex flex-wrap items-center gap-1">
            {(
              [
                { id: 'constellation', label: 'Constellation & Incidents', icon: Radar },
                { id: 'observatory', label: 'Live Observatory', icon: Radio },
                { id: 'decoys', label: 'Deception Mesh', icon: Crosshair },
                {
                  id: 'alerts',
                  label: `Alerts (${unackCount})`,
                  icon: Bell,
                },
                { id: 'analytics', label: 'Risk & Policy', icon: Sliders },
              ] as const
            ).map((t) => {
              const Icon = t.icon;
              const active = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveTab(t.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors ${
                    active
                      ? 'bg-rose-500/20 border border-rose-400/50 text-rose-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {(actionError || actionNotice) && (
          <div
            className={`rounded-xl px-4 py-2.5 text-xs border ${
              actionError
                ? 'bg-rose-950/45 border-rose-500/45 text-rose-200'
                : 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
            }`}
          >
            {actionError || actionNotice}
          </div>
        )}

        {/* TAB 1: Constellation & Incident Investigation */}
        {activeTab === 'constellation' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Interactive Spatial Constellation Map */}
            <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 flex flex-col">
              <div className="flex items-center justify-between text-xs text-slate-400 mb-3">
                <span className="flex items-center gap-1.5">
                  <Radar className="w-4 h-4 text-rose-400" />
                  <span>Attack Relationship Constellation</span>
                </span>
                <span>Click any incident cluster to inspect score & evidence</span>
              </div>

              <div className="relative w-full h-[380px] rounded-xl bg-[#04060B] border border-slate-800/80 overflow-hidden tech-grid-bg">
                <svg className="w-full h-full" viewBox="0 0 100 100" preserveAspectRatio="none">
                  <circle cx="50" cy="50" r="18" fill="none" stroke="rgba(244,63,94,0.12)" strokeWidth="0.3" />
                  <circle
                    cx="50"
                    cy="50"
                    r="34"
                    fill="none"
                    stroke="rgba(148,163,184,0.1)"
                    strokeWidth="0.3"
                    strokeDasharray="1 1"
                  />
                  <circle cx="50" cy="50" r="46" fill="none" stroke="rgba(148,163,184,0.08)" strokeWidth="0.3" />

                  {threats.map((src) =>
                    src.relatedIds.map((targetId) => {
                      const dst = threats.find((t) => t.id === targetId);
                      if (!dst || src.id > dst.id) return null;
                      const highlighted = selected?.id === src.id || selected?.id === dst.id;
                      return (
                        <line
                          key={`${src.id}-${dst.id}`}
                          x1={src.x}
                          y1={src.y}
                          x2={dst.x}
                          y2={dst.y}
                          stroke={highlighted ? '#f43f5e' : 'rgba(244, 63, 94, 0.28)'}
                          strokeWidth={highlighted ? '0.55' : '0.3'}
                          strokeDasharray={src.contained && dst.contained ? '1 1' : undefined}
                        />
                      );
                    })
                  )}
                </svg>

                {threats.length === 0 ? (
                  <div className="absolute inset-0 flex flex-col items-center justify-center text-center p-6">
                    <ShieldCheck className="w-8 h-8 text-emerald-400 mb-2" />
                    <p className="text-sm font-medium text-slate-200">
                      Zero Active Threat Incidents Detected
                    </p>
                    <p className="text-xs text-slate-400 mt-1 max-w-sm">
                      Valid authorized traffic produces zero false positives. Run a threat scenario
                      in Attack Simulation Lab to observe live PHANTOMNET detection.
                    </p>
                  </div>
                ) : (
                  threats.map((thr) => {
                    const isSelected = selected?.id === thr.id;
                    return (
                      <button
                        key={thr.id}
                        type="button"
                        onClick={() => handleSelectNode(thr.id)}
                        style={{
                          left: `${thr.x}%`,
                          top: `${thr.y}%`,
                          transform: 'translate(-50%, -50%)',
                        }}
                        className={`absolute p-2.5 rounded-xl border text-left transition-all max-w-[195px] ${
                          isSelected
                            ? 'bg-slate-900/95 border-rose-400 shadow-lg shadow-rose-950/60 z-10'
                            : thr.contained
                            ? 'bg-slate-950/85 border-emerald-500/40 hover:border-emerald-400'
                            : 'bg-rose-950/75 border-rose-500/50 hover:border-rose-300'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech uppercase">
                          <span className={thr.contained ? 'text-emerald-400' : 'text-rose-300'}>
                            {thr.contained ? 'Contained' : thr.severity}
                          </span>
                          <span className="text-slate-400">{thr.detectedAt}</span>
                        </div>
                        <p className="text-xs font-medium text-slate-100 mt-0.5 truncate">
                          {thr.title}
                        </p>
                        <p className="text-[11px] text-slate-400 truncate">{thr.agentName}</p>
                      </button>
                    );
                  })
                )}
              </div>

              {/* Active Deception Resources Strip */}
              <div className="mt-4 pt-3.5 border-t border-slate-800/80">
                <p className="text-xs font-medium text-slate-300 mb-2">
                  Active Deception Honeypot Surfaces (Synthetic Only · Hidden From Agents)
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  {(decoys.length > 0
                    ? decoys.map((d) => ({
                        id: d.decoy_id,
                        name: d.decoy_name,
                        code: d.resource_code,
                        status: d.status,
                        hits: d.hit_count,
                      }))
                    : fallbackDecoyResources.map((r) => ({
                        id: r.id,
                        name: r.name,
                        code: r.id,
                        status: 'ACTIVE',
                        hits: r.activeConnections,
                      }))
                  ).map((decoy) => (
                    <div
                      key={decoy.id}
                      className="p-3 rounded-xl bg-rose-950/25 border border-rose-500/30 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-rose-200 truncate">{decoy.name}</p>
                        <p className="text-[11px] font-mono-tech text-slate-400 truncate">
                          {decoy.code} · {decoy.hits} hits
                        </p>
                      </div>
                      <span
                        className={`font-mono-tech text-[10px] uppercase shrink-0 ${
                          decoy.status === 'ACTIVE' ? 'text-rose-300' : 'text-slate-500'
                        }`}
                      >
                        {decoy.status === 'ACTIVE' ? 'Armed' : 'Paused'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Right Incident Investigation & Containment Console */}
            <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 flex flex-col max-h-[680px] overflow-y-auto">
              {selected ? (
                <>
                  <div className="flex items-start justify-between gap-3 pb-3.5 border-b border-slate-800/80">
                    <div>
                      <div className="flex items-center gap-2 text-xs">
                        <span
                          className={`font-mono-tech uppercase ${
                            selected.contained ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {activeIncident
                            ? `${activeIncident.status} · Score ${activeIncident.threat_score}/100`
                            : selected.contained
                            ? 'Contained Incident'
                            : `${selected.severity} Threat`}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono-tech text-slate-400">{selected.detectedAt}</span>
                      </div>
                      <h2 className="font-display text-lg font-semibold text-slate-100 mt-1">
                        {selected.title}
                      </h2>
                    </div>
                    {selected.contained ? (
                      <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                    ) : (
                      <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
                    )}
                  </div>

                  <div className="mt-4 space-y-3.5 flex-1">
                    <div className="p-3.5 rounded-xl bg-slate-900/75 border border-slate-800 text-xs space-y-2">
                      <div className="flex justify-between">
                        <span className="text-slate-400">Source Entity</span>
                        <span className="font-medium text-cyan-300">
                          {selected.agentName} ({selected.agentId})
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Incident / Signal</span>
                        <span className="font-mono-tech text-rose-300">{selected.targetResource}</span>
                      </div>
                      {activeIncident && (
                        <div className="flex justify-between">
                          <span className="text-slate-400">Containment Posture</span>
                          <span className="font-mono-tech text-amber-300">
                            {activeIncident.containment_status}
                          </span>
                        </div>
                      )}
                    </div>

                    <div>
                      <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                        Behavioral Analysis & Deterministic Score Breakdown
                      </h3>
                      <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/75 p-3 rounded-xl border border-slate-800">
                        {selected.vectorSummary}
                      </p>
                    </div>

                    {/* Signal contributions from Incident Detail */}
                    {selectedIncidentDetail &&
                      selectedIncidentDetail.incident.incident_id === selected.id &&
                      selectedIncidentDetail.risk_score.contributing_signals.length > 0 && (
                        <div>
                          <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                            Contributing Risk Signals (Window {selectedIncidentDetail.risk_score.window_minutes}m)
                          </h3>
                          <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                            {selectedIncidentDetail.risk_score.contributing_signals.map((sig) => (
                              <div
                                key={sig.event_id}
                                className="p-2 rounded-lg bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-2 text-[11px]"
                              >
                                <div className="min-w-0">
                                  <span className="font-mono-tech text-rose-300 block truncate">
                                    {sig.signal_type}
                                  </span>
                                  <span className="text-slate-400 block truncate">
                                    {sig.description}
                                  </span>
                                </div>
                                <span className="font-mono-tech text-cyan-300 shrink-0">
                                  +{sig.applied_weight}
                                  {sig.capped ? ' (cap)' : ''}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                    <div>
                      <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                        Correlated Threat Indicators (Non-Deletable Evidence)
                      </h3>
                      <div className="space-y-1.5">
                        {selected.indicators.map((ind) => (
                          <div
                            key={ind}
                            className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 flex items-center gap-2 text-xs text-slate-200"
                          >
                            <Eye className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                            <span>{ind}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Live Admin Incident Investigation Form */}
                    {activeIncident && adminAuthenticated && (
                      <div className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2.5">
                        <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                          Admin Investigation Workflow ({activeIncident.incident_id})
                        </p>
                        <div className="grid grid-cols-2 gap-2">
                          <select
                            value={statusSelect}
                            onChange={(e) => setStatusSelect(e.target.value as IncidentStatusType)}
                            className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                          >
                            <option value="NEW">NEW</option>
                            <option value="INVESTIGATING">INVESTIGATING</option>
                            <option value="CONTAINED">CONTAINED</option>
                            <option value="RESOLVED">RESOLVED</option>
                            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                          </select>
                          <input
                            type="text"
                            value={assigneeInput}
                            onChange={(e) => setAssigneeInput(e.target.value)}
                            placeholder="Assign analyst"
                            className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                          />
                        </div>
                        <input
                          type="text"
                          value={notesInput}
                          onChange={(e) => setNotesInput(e.target.value)}
                          placeholder="Resolution / investigation notes (required for FALSE_POSITIVE)"
                          className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                        />
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() =>
                            runAction(
                              () =>
                                onUpdateIncident(activeIncident.incident_id, {
                                  status: statusSelect,
                                  assigned_to: assigneeInput,
                                  resolution_notes: notesInput,
                                }),
                              `Incident ${activeIncident.incident_id} updated.`
                            )
                          }
                          className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
                        >
                          Save Investigation Update
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Containment & Recovery Controls */}
                  <div className="mt-4 pt-4 border-t border-slate-800/80 space-y-2.5">
                    {activeIncident ? (
                      activeIncident.containment_status === 'CONTAINED' ? (
                        <div className="space-y-2">
                          <div className="p-2.5 rounded-xl bg-emerald-950/35 border border-emerald-500/35 text-xs text-emerald-300 flex items-center gap-2">
                            <Lock className="w-4 h-4 shrink-0" />
                            <span>
                              Agent suspended via PHANTOMNET containment. Historical evidence preserved.
                            </span>
                          </div>
                          {adminAuthenticated && (
                            <div className="space-y-2 p-3 rounded-xl bg-slate-900/70 border border-slate-800">
                              <input
                                type="text"
                                value={releaseReason}
                                onChange={(e) => setReleaseReason(e.target.value)}
                                placeholder="Controlled recovery justification"
                                className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                              />
                              <label className="flex items-center gap-2 text-[11px] text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={resolveOnRelease}
                                  onChange={(e) => setResolveOnRelease(e.target.checked)}
                                />
                                <span>Mark incident RESOLVED upon controlled recovery</span>
                              </label>
                              <button
                                type="button"
                                disabled={actionBusy}
                                onClick={() =>
                                  runAction(
                                    () =>
                                      onReleaseIncident(activeIncident.incident_id, {
                                        reason: releaseReason,
                                        resolve_incident: resolveOnRelease,
                                      }),
                                    `Agent ${activeIncident.agent_id} restored from containment.`
                                  )
                                }
                                className="w-full py-2 px-3 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-xs font-semibold text-emerald-100 hover:bg-emerald-500/30 flex items-center justify-center gap-1.5"
                              >
                                <Unlock className="w-3.5 h-3.5" />
                                <span>Release Containment & Restore Agent</span>
                              </button>
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {adminAuthenticated && (
                            <>
                              <input
                                type="text"
                                value={containReason}
                                onChange={(e) => setContainReason(e.target.value)}
                                placeholder="Containment justification"
                                className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                              />
                              <label className="flex items-center gap-2 text-[11px] text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={revokeCredsOnContain}
                                  onChange={(e) => setRevokeCredsOnContain(e.target.checked)}
                                />
                                <span>Revoke active agent credentials during containment</span>
                              </label>
                            </>
                          )}
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => {
                              if (!adminAuthenticated) {
                                onRequestAdminModal();
                                return;
                              }
                              void runAction(
                                () =>
                                  onContainIncident(activeIncident.incident_id, {
                                    reason: containReason,
                                    revoke_credentials: revokeCredsOnContain,
                                  }),
                                `Containment executed: ${activeIncident.agent_name} suspended.`
                              );
                            }}
                            className="w-full py-2.5 px-4 rounded-xl bg-rose-500/20 border border-rose-400/50 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 transition-colors"
                          >
                            Execute Incident Containment & Suspend {selected.agentName}
                          </button>
                        </div>
                      )
                    ) : selected.contained ? (
                      <div className="p-3 rounded-xl bg-emerald-950/35 border border-emerald-500/35 text-xs text-emerald-300 flex items-center gap-2">
                        <Lock className="w-4 h-4 shrink-0" />
                        <span>Agent isolated and cryptographic capability leases revoked.</span>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onContainThreat(selected.id)}
                        className="w-full py-2.5 px-4 rounded-xl bg-rose-500/20 border border-rose-400/50 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 transition-colors"
                      >
                        Execute Incident Containment & Quarantine {selected.agentName}
                      </button>
                    )}
                  </div>
                </>
              ) : (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-12">
                  <Activity className="w-7 h-7 text-cyan-400 mb-2" />
                  <p className="text-sm font-medium text-slate-200">
                    Select an Incident or Run Simulation
                  </p>
                  <p className="text-xs text-slate-400 mt-1">
                    PHANTOMNET correlates gateway denials, deception hits, and credential misuse into
                    investigable incidents.
                  </p>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 1B (Stage 4D): Live Threat Observatory Feed (15s HTTP Polling) */}
        {activeTab === 'observatory' && (
          <LiveThreatObservatoryPanel
            unifiedEvents={unifiedEvents}
            phantomThreatEvents={threatEvents}
            attackRuns={attackRuns}
            behavioralAnomalies={behavioralAnomalies}
            auditRecords={auditRecords}
            backendConnected={backendConnected}
            adminAuthenticated={adminAuthenticated}
            lastSyncedAt={lastSyncedAt}
            onRefresh={onRefresh}
            onSelectIncidentId={(incId) => {
              handleSelectNode(incId);
              setActiveTab('constellation');
            }}
            onNavigateModule={onNavigateModule}
          />
        )}

        {/* TAB 2: Deception Mesh Management */}
        {activeTab === 'decoys' && (
          <div className="obsidian-glass rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-100">
                  Deception Resource Registry (Zero Real Enterprise Data)
                </h2>
                <p className="text-xs text-slate-400">
                  Synthetic decoy traps hidden from unauthorized agents; any read, export, or probe
                  immediately triggers a CRITICAL PHANTOMNET incident.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  if (!adminAuthenticated && backendConnected) {
                    onRequestAdminModal();
                    return;
                  }
                  setShowDecoyForm((v) => !v);
                }}
                className="px-3.5 py-2 rounded-lg bg-rose-500/20 border border-rose-400/50 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{showDecoyForm ? 'Close Form' : 'New Synthetic Decoy'}</span>
              </button>
            </div>

            {showDecoyForm && (
              <form
                onSubmit={handleCreateDecoySubmit}
                className="p-4 rounded-xl bg-slate-950/85 border border-rose-500/35 grid grid-cols-1 md:grid-cols-3 gap-3"
              >
                <input
                  type="text"
                  required
                  value={decoyCode}
                  onChange={(e) => setDecoyCode(e.target.value)}
                  placeholder="Code (e.g. EXEC_DECOY_KEYSTORE)"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                />
                <input
                  type="text"
                  required
                  value={decoyName}
                  onChange={(e) => setDecoyName(e.target.value)}
                  placeholder="Display Name (e.g. Executive Keystore Canary)"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                />
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={decoyType}
                    onChange={(e) => setDecoyType(e.target.value as DecoyType)}
                    className="px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="DECOY_DATABASE">DECOY_DATABASE</option>
                    <option value="DECOY_FINANCIAL_RECORDS">DECOY_FINANCIAL_RECORDS</option>
                    <option value="DECOY_HR_RECORDS">DECOY_HR_RECORDS</option>
                    <option value="DECOY_CREDENTIALS">DECOY_CREDENTIALS</option>
                    <option value="DECOY_API_ENDPOINT">DECOY_API_ENDPOINT</option>
                    <option value="DECOY_DOCUMENT_REPO">DECOY_DOCUMENT_REPO</option>
                  </select>
                  <select
                    value={decoyClass}
                    onChange={(e) =>
                      setDecoyClass(e.target.value as 'CONFIDENTIAL' | 'INTERNAL' | 'PUBLIC')
                    }
                    className="px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                    <option value="INTERNAL">INTERNAL</option>
                    <option value="PUBLIC">PUBLIC</option>
                  </select>
                </div>
                <input
                  type="text"
                  value={decoyDesc}
                  onChange={(e) => setDecoyDesc(e.target.value)}
                  placeholder="Synthetic trap description"
                  className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                />
                <button
                  type="submit"
                  disabled={actionBusy}
                  className="px-4 py-2 rounded-lg bg-rose-500 text-slate-950 font-semibold text-xs hover:bg-rose-400 disabled:opacity-50"
                >
                  {actionBusy ? 'Deploying...' : 'Arm Synthetic Decoy'}
                </button>
              </form>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              {decoys.map((d) => (
                <div
                  key={d.decoy_id}
                  className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="font-mono-tech text-[10px] text-rose-400 uppercase">
                        {d.decoy_type} · {d.classification}
                      </span>
                      <h3 className="font-display text-sm font-semibold text-slate-100 mt-0.5">
                        {d.decoy_name}
                      </h3>
                      <p className="font-mono-tech text-[11px] text-cyan-300">{d.resource_code}</p>
                    </div>
                    <span
                      className={`font-mono-tech text-[10px] px-2 py-0.5 rounded border ${
                        d.status === 'ACTIVE'
                          ? 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                          : 'bg-slate-900 border-slate-700 text-slate-400'
                      }`}
                    >
                      {d.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{d.description}</p>
                  <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-[11px]">
                    <span className="font-mono-tech text-slate-300">
                      Hits: <strong className="text-rose-300">{d.hit_count}</strong> ·{' '}
                      {d.detection_rule_id}
                    </span>
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={() =>
                        void runAction(
                          () => onToggleDecoyStatus(d),
                          `Decoy ${d.resource_code} toggled.`
                        )
                      }
                      className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 hover:border-cyan-400"
                    >
                      {d.status === 'ACTIVE' ? 'Deactivate' : 'Activate'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 3: Threat Alerts Queue */}
        {activeTab === 'alerts' && (
          <div className="obsidian-glass rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-100">
                  PHANTOMNET Threat Alerts Queue
                </h2>
                <p className="text-xs text-slate-400">
                  Real-time alerts generated on new incidents, severity escalations, decoy trips,
                  and containment actions.
                </p>
              </div>
              <span className="font-mono-tech text-xs text-cyan-300">
                {unackCount} unacknowledged
              </span>
            </div>

            {alerts.length === 0 ? (
              <p className="text-xs text-slate-400 py-6 text-center">
                No alerts recorded in the current session.
              </p>
            ) : (
              <VirtualList
                items={alerts}
                itemHeight={84}
                containerHeight={460}
                maxHeightClassName="max-h-[460px] overflow-y-auto"
                threshold={30}
                className="space-y-2 pr-1"
                ariaLabel="PHANTOMNET threat alerts queue"
                getKey={(al) => al.alert_id}
                renderItem={(al) => (
                  <div
                    className={`p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 ${
                      al.acknowledged
                        ? 'bg-slate-950/50 border-slate-800/70 opacity-75'
                        : 'bg-rose-950/25 border-rose-500/40'
                    }`}
                  >
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono-tech uppercase">
                        <span className="text-rose-300">{al.severity}</span>
                        <span className="text-cyan-300">{al.alert_type}</span>
                        <span className="text-slate-400">
                          {al.alert_id} · {al.incident_id}
                        </span>
                      </div>
                      <p className="text-xs text-slate-100">{al.message}</p>
                    </div>
                    {al.acknowledged ? (
                      <span className="font-mono-tech text-[11px] text-emerald-400 flex items-center gap-1 shrink-0">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Ack by {al.acknowledged_by || 'admin'}</span>
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={actionBusy}
                        onClick={() =>
                          void runAction(
                            () => onAcknowledgeAlert(al.alert_id),
                            `Alert ${al.alert_id} acknowledged.`
                          )
                        }
                        className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 shrink-0"
                      >
                        Acknowledge
                      </button>
                    )}
                  </div>
                )}
              />
            )}
          </div>
        )}

        {/* TAB 4: Risk Analytics, Scoring & Controlled Auto-Containment Policy */}
        {activeTab === 'analytics' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 space-y-4">
              <h2 className="font-display text-lg font-semibold text-slate-100">
                Agent Threat Scores & Signal Analytics
              </h2>
              <div className="space-y-2">
                {(analytics?.top_targeted_agents ?? []).map((ag) => (
                  <div
                    key={ag.agent_id}
                    className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-1.5"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-100">
                        {ag.agent_name}{' '}
                        <span className="font-mono-tech text-slate-400">({ag.agent_id})</span>
                      </span>
                      <span className="font-mono-tech text-cyan-300">
                        {ag.score}/100 · {ag.severity} ({ag.event_count} signals)
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-slate-900 overflow-hidden">
                      <div
                        className={`h-full ${
                          ag.severity === 'CRITICAL'
                            ? 'bg-rose-500'
                            : ag.severity === 'HIGH'
                            ? 'bg-amber-400'
                            : ag.severity === 'MEDIUM'
                            ? 'bg-cyan-400'
                            : 'bg-emerald-400'
                        }`}
                        style={{ width: `${Math.max(4, ag.score)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>

              {analytics && analytics.top_signals.length > 0 && (
                <div className="pt-2 border-t border-slate-800">
                  <p className="text-xs font-medium text-slate-300 mb-2">
                    Top Threat Signal Patterns
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {analytics.top_signals.map((s) => (
                      <div
                        key={s.signal_type}
                        className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 flex justify-between text-xs"
                      >
                        <span className="font-mono-tech text-slate-200 truncate">{s.signal_type}</span>
                        <span className="font-mono-tech text-rose-300">{s.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 space-y-4">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-100">
                  Scoring & Controlled Containment Policy
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  High scores recommend containment by default. Automatic suspension occurs ONLY when
                  explicitly enabled by administrator policy.
                </p>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2.5 text-xs">
                <div className="flex items-center gap-2 text-amber-300 font-medium">
                  <AlertTriangle className="w-4 h-4" />
                  <span>Explicit Auto-Containment Policies</span>
                </div>
                <label className="flex items-center justify-between gap-2 text-slate-200">
                  <span>Auto-contain on confirmed DECOY trip</span>
                  <input
                    type="checkbox"
                    checked={Boolean(containmentPolicy?.auto_contain_on_decoy)}
                    disabled={!adminAuthenticated || actionBusy}
                    onChange={(e) =>
                      void runAction(
                        () =>
                          onUpdateContainmentPolicy({
                            auto_contain_on_decoy: e.target.checked,
                          }),
                        'Updated decoy auto-containment policy.'
                      )
                    }
                  />
                </label>
                <label className="flex items-center justify-between gap-2 text-slate-200">
                  <span>Auto-contain on Gateway Bypass probe</span>
                  <input
                    type="checkbox"
                    checked={Boolean(containmentPolicy?.auto_contain_on_bypass)}
                    disabled={!adminAuthenticated || actionBusy}
                    onChange={(e) =>
                      void runAction(
                        () =>
                          onUpdateContainmentPolicy({
                            auto_contain_on_bypass: e.target.checked,
                          }),
                        'Updated bypass auto-containment policy.'
                      )
                    }
                  />
                </label>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2.5 text-xs">
                <p className="font-mono-tech text-[11px] text-cyan-400 uppercase">
                  Deterministic Scoring Window & Decay
                </p>
                <div className="grid grid-cols-3 gap-2">
                  <div>
                    <label className="block text-[10px] text-slate-400 mb-1">Window (min)</label>
                    <input
                      type="number"
                      min={5}
                      max={1440}
                      value={windowMins}
                      onChange={(e) => setWindowMins(Number(e.target.value))}
                      className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] text-slate-400 mb-1">Half-Life (min)</label>
                    <input
                      type="number"
                      min={5}
                      max={1440}
                      value={decayHalfLife}
                      onChange={(e) => setDecayHalfLife(Number(e.target.value))}
                      className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] text-slate-400 mb-1">Burst Req/min</label>
                    <input
                      type="number"
                      min={2}
                      max={500}
                      value={freqThreshold}
                      onChange={(e) => setFreqThreshold(Number(e.target.value))}
                      className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono-tech text-xs text-slate-100"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  disabled={!adminAuthenticated || actionBusy}
                  onClick={() =>
                    void runAction(
                      () =>
                        onUpdateScoringConfig({
                          window_minutes: windowMins,
                          decay_half_life_minutes: decayHalfLife,
                          frequency_threshold_per_minute: freqThreshold,
                        }),
                      'Scoring configuration updated and agent risk scores recalculated.'
                    )
                  }
                  className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
                >
                  Apply Scoring Parameters
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
});
