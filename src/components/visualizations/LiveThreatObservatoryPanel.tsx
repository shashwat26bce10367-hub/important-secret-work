import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, RefreshCw } from 'lucide-react';
import type {
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAnomalyOut,
  ThreatEventOut,
  UnifiedSecurityEventOut,
} from '../../types/api';
import type { ModuleId } from '../../types/nexus';
import {
  buildObservatoryEvents,
  computeDataFreshness,
  type EvidenceProvenanceBadge,
  type ObservatoryEventItem,
} from '../../services/commandCenterData';
import { analyticsWorkerBridge } from '../../workers/workerBridge';
import { VirtualList } from '../common/VirtualList';

interface LiveThreatObservatoryPanelProps {
  unifiedEvents: UnifiedSecurityEventOut[];
  phantomThreatEvents: ThreatEventOut[];
  attackRuns: AttackSimulationRunOut[];
  behavioralAnomalies: BehavioralAnomalyOut[];
  auditRecords: AuditRecordOut[];
  backendConnected: boolean;
  adminAuthenticated: boolean;
  lastSyncedAt: string | null;
  onRefresh: () => void;
  onSelectIncidentId?: (incidentId: string) => void;
  onNavigateModule?: (mod: ModuleId) => void;
}

function severityColor(sev: ObservatoryEventItem['severity']): string {
  switch (sev) {
    case 'CRITICAL':
      return 'text-rose-400';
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

export const LiveThreatObservatoryPanel: React.FC<LiveThreatObservatoryPanelProps> = ({
  unifiedEvents,
  phantomThreatEvents,
  attackRuns,
  behavioralAnomalies,
  auditRecords,
  backendConnected,
  adminAuthenticated,
  lastSyncedAt,
  onRefresh,
  onSelectIncidentId,
  onNavigateModule,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | ObservatoryEventItem['severity']>('ALL');
  const [provenanceFilter, setProvenanceFilter] = useState<'ALL' | EvidenceProvenanceBadge>('ALL');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | ObservatoryEventItem['detectionSource']>('ALL');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  const allEvents = useMemo(
    () =>
      buildObservatoryEvents({
        unifiedEvents,
        phantomThreatEvents,
        attackRuns,
        behavioralAnomalies,
        auditRecords,
      }),
    [unifiedEvents, phantomThreatEvents, attackRuns, behavioralAnomalies, auditRecords]
  );

  const filteredEvents = useMemo(
    () =>
      allEvents.filter((ev) => {
        if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
        if (provenanceFilter !== 'ALL' && ev.provenance !== provenanceFilter) return false;
        if (sourceFilter !== 'ALL' && ev.detectionSource !== sourceFilter) return false;
        return true;
      }),
    [allEvents, severityFilter, provenanceFilter, sourceFilter]
  );

  const selectedEvent =
    filteredEvents.find((e) => e.id === selectedEventId) ?? filteredEvents[0] ?? null;

  const freshness = computeDataFreshness(
    backendConnected ? 'connected' : 'offline',
    lastSyncedAt
  );

  const liveCount = useMemo(
    () => allEvents.filter((e) => e.provenance === 'LIVE_BACKEND_EVIDENCE').length,
    [allEvents]
  );
  const synthCount = useMemo(
    () => allEvents.filter((e) => e.provenance === 'SYNTHETIC_DEMO_EVIDENCE').length,
    [allEvents]
  );

  const [workerAgg, setWorkerAgg] = useState<{ totalCount: number; activeAgents: number } | null>(
    null
  );

  useEffect(() => {
    if (allEvents.length === 0) {
      setWorkerAgg(null);
      return;
    }
    const controller = new AbortController();
    const events = allEvents.slice(0, 5000).map((ev) => ({
      id: ev.id,
      timestamp: ev.timestamp,
      severity: ev.severity,
      agent_id: ev.agentId ?? undefined,
      resource_id: ev.resourceOrDestination,
      category: ev.detectionSource,
    }));

    void analyticsWorkerBridge
      .aggregateEvents({ events }, { priority: 'NORMAL', signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setWorkerAgg({
            totalCount: res.totalCount,
            activeAgents: Object.keys(res.byAgent).length,
          });
        }
      })
      .catch(() => {
        // Non-blocking worker telemetry
      });

    return () => controller.abort();
  }, [allEvents]);

  const renderEventItem = useCallback(
    (ev: ObservatoryEventItem) => {
      const isSelected = selectedEvent?.id === ev.id;
      return (
        <button
          type="button"
          onClick={() => setSelectedEventId(ev.id)}
          className={`w-full text-left p-3 mb-2 rounded-xl border transition-colors ${
            isSelected
              ? 'bg-cyan-950/45 border-cyan-400/60'
              : 'bg-slate-900/65 border-slate-800 hover:border-slate-600'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="flex items-center gap-2 min-w-0">
              <span className={`font-mono-tech font-semibold ${severityColor(ev.severity)}`}>
                {ev.severity}
              </span>
              <span className="text-slate-500" aria-hidden="true">
                ·
              </span>
              <span className="font-medium text-slate-100 truncate">{ev.agentName}</span>
              <span className="text-slate-500" aria-hidden="true">
                ·
              </span>
              <span className="font-mono-tech text-slate-300 truncate">
                {ev.detectionSource}
              </span>
            </div>
            <span className="font-mono-tech text-[10px] text-slate-400 tabular-nums shrink-0">
              {new Date(ev.timestamp).toISOString().slice(11, 19)} UTC
            </span>
          </div>
          <p className="text-xs text-slate-300 mt-1 line-clamp-2">{ev.summary}</p>
          <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono-tech text-slate-400 mt-1.5">
            <span>Target: {ev.resourceOrDestination}</span>
            <span aria-hidden="true">·</span>
            <span>Decision: {ev.decision}</span>
            <span aria-hidden="true">·</span>
            <span
              className={
                ev.provenance === 'SYNTHETIC_DEMO_EVIDENCE'
                  ? 'text-violet-300'
                  : 'text-emerald-300'
              }
            >
              {ev.provenance}
            </span>
          </div>
        </button>
      );
    },
    [selectedEvent?.id]
  );

  return (
    <div className="space-y-4">
      {/* Top Status & Filter Controls */}
      <div className="obsidian-glass rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
              <span className="font-mono-tech text-cyan-300">HTTP 15s Polling Feed</span>
              <span aria-hidden="true">·</span>
              <span
                className={`font-mono-tech ${
                  freshness.state === 'FRESH'
                    ? 'text-emerald-300'
                    : freshness.state === 'STALE'
                    ? 'text-amber-300'
                    : 'text-rose-400'
                }`}
              >
                {freshness.label}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono-tech tabular-nums text-slate-300">
                {liveCount} Live Backend · {synthCount} Synthetic Demo
                {workerAgg ? ` · ${workerAgg.activeAgents} Active Actors` : ''}
              </span>
            </div>
            <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
              Live Cross-Module Threat Observatory
            </h2>
          </div>

          <button
            type="button"
            onClick={onRefresh}
            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200 hover:border-cyan-400/60 transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Poll Now</span>
          </button>
        </div>

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-950/80 border border-slate-800">
            {(['ALL', 'LIVE_BACKEND_EVIDENCE', 'SYNTHETIC_DEMO_EVIDENCE'] as const).map((prov) => (
              <button
                key={prov}
                type="button"
                onClick={() => setProvenanceFilter(prov)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                  provenanceFilter === prov
                    ? 'bg-cyan-500/20 text-cyan-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {prov === 'ALL'
                  ? 'All Provenance'
                  : prov === 'LIVE_BACKEND_EVIDENCE'
                  ? 'Live Backend'
                  : 'Synthetic Demo'}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter observatory by severity"
            value={severityFilter}
            onChange={(e) =>
              setSeverityFilter(e.target.value as 'ALL' | ObservatoryEventItem['severity'])
            }
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
          </select>

          <select
            aria-label="Filter observatory by detection source"
            value={sourceFilter}
            onChange={(e) =>
              setSourceFilter(e.target.value as 'ALL' | ObservatoryEventItem['detectionSource'])
            }
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value="ALL">All Sources</option>
            <option value="PHANTOMNET">PHANTOMNET</option>
            <option value="UNIFIED_INTELLIGENCE">Unified Intelligence</option>
            <option value="ATTACK_SIMULATION">Attack Simulation</option>
            <option value="BEHAVIORAL_INTELLIGENCE">Behavioral Intelligence</option>
            <option value="PROOFLOOP">PROOFLOOP</option>
            <option value="ORACLE_ZERO">ORACLE ZERO</option>
            <option value="DATASHADOW">DATASHADOW</option>
            <option value="DELEGATE_ZERO">DELEGATE ZERO</option>
          </select>
        </div>
      </div>

      {/* Main Split: Feed + Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 obsidian-glass rounded-2xl p-4 space-y-2 max-h-[540px] overflow-y-auto">
          {!adminAuthenticated && backendConnected ? (
            <div className="py-10 text-center text-xs text-slate-400">
              Sign in with an authorized operator account to inspect privileged cross-module
              telemetry events.
            </div>
          ) : filteredEvents.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-400">
              No backend security events match the selected filters. Trigger a live gateway check or
              controlled attack simulation to observe real events here.
            </div>
          ) : (
            <VirtualList
              items={filteredEvents}
              itemHeight={106}
              containerHeight={500}
              threshold={30}
              ariaLabel="Filtered security threat events"
              getKey={(ev) => ev.id}
              renderItem={renderEventItem}
            />
          )}
        </div>

        {/* Selected Event Provenance & Evidence References */}
        <div className="obsidian-glass rounded-2xl p-4 flex flex-col justify-between gap-4">
          {selectedEvent ? (
            <div className="space-y-3 text-xs">
              <div>
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  Event Forensics
                </p>
                <h3 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                  {selectedEvent.detectionSource.replace(/_/g, ' ')}
                </h3>
                <p className="text-[11px] font-mono-tech text-slate-400 mt-0.5 break-all">
                  {selectedEvent.id}
                </p>
              </div>

              <div className="space-y-1.5 pt-2 border-t border-slate-800/80">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Severity</span>
                  <span className={`font-mono-tech font-medium ${severityColor(selectedEvent.severity)}`}>
                    {selectedEvent.severity}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Agent</span>
                  <span className="font-mono-tech text-slate-200 truncate">
                    {selectedEvent.agentId ?? selectedEvent.agentName}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Resource / Dest</span>
                  <span className="font-mono-tech text-slate-200 truncate">
                    {selectedEvent.resourceOrDestination}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Decision</span>
                  <span className="font-mono-tech text-slate-200">{selectedEvent.decision}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Provenance</span>
                  <span
                    className={`font-mono-tech ${
                      selectedEvent.isSyntheticDemo ? 'text-violet-300' : 'text-emerald-300'
                    }`}
                  >
                    {selectedEvent.provenance}
                  </span>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 text-slate-300">
                {selectedEvent.summary}
              </div>

              <div className="space-y-1.5 pt-2 border-t border-slate-800/80 font-mono-tech text-[11px]">
                <p className="text-slate-400 font-sans text-xs font-medium">
                  Linked Evidence & Incident References
                </p>
                <div className="text-slate-300">
                  Incident: {selectedEvent.incidentId ?? 'Not linked'}
                </div>
                <div className="text-slate-300">
                  PROOFLOOP: {selectedEvent.proofloopId ?? 'Not linked'}
                </div>
                <div className="text-slate-300">
                  ORACLE ZERO: {selectedEvent.oracleEvidenceId ?? 'Not linked'}
                </div>
                <div className="text-slate-300">
                  Audit Record: {selectedEvent.auditRecordId ?? 'Not linked'}
                </div>
                {selectedEvent.simulationRunId && (
                  <div className="text-violet-300">
                    Simulation Run: {selectedEvent.simulationRunId}
                  </div>
                )}
                {selectedEvent.anomalyId && (
                  <div className="text-amber-300">Anomaly: {selectedEvent.anomalyId}</div>
                )}
              </div>

              <div className="flex flex-wrap gap-2 pt-2">
                {selectedEvent.incidentId && onSelectIncidentId && (
                  <button
                    type="button"
                    onClick={() => onSelectIncidentId(selectedEvent.incidentId!)}
                    className="px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200 hover:bg-rose-500/25 transition-colors flex items-center gap-1"
                  >
                    <span>Inspect Incident</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
                {onNavigateModule && (
                  <button
                    type="button"
                    onClick={() => onNavigateModule('evidence')}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 transition-colors flex items-center gap-1"
                  >
                    <span>Open Evidence Vault</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500 py-8 text-center">
              Select any event from the feed to inspect its provenance and evidence references.
            </p>
          )}
        </div>
      </div>
    </div>
  );
};
