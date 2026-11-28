import React, { useEffect, useMemo, useState } from 'react';
import { ArrowUpRight } from 'lucide-react';
import type {
  AttackSimulationRunOut,
  BehavioralOverviewOut,
  IntelligenceOverviewOut,
  ThreatIncidentOut,
} from '../../types/api';
import type { EnterpriseResource, ModuleId } from '../../types/nexus';
import { buildRiskHeatmapRows, type RiskHeatmapRow } from '../../services/commandCenterData';
import { analyticsWorkerBridge } from '../../workers/workerBridge';

interface RiskHeatmapPanelProps {
  behavioralOverview: BehavioralOverviewOut | null;
  intelligenceOverview: IntelligenceOverviewOut | null;
  incidents: ThreatIncidentOut[];
  attackRuns: AttackSimulationRunOut[];
  resources: EnterpriseResource[];
  onNavigateModule?: (mod: ModuleId) => void;
}

function heatCellBg(score: number): string {
  if (score >= 75) return 'bg-rose-500/25 border-rose-500/50 text-rose-200';
  if (score >= 50) return 'bg-orange-500/20 border-orange-500/45 text-orange-200';
  if (score >= 25) return 'bg-amber-500/15 border-amber-500/40 text-amber-200';
  return 'bg-cyan-500/10 border-cyan-500/30 text-cyan-200';
}

function severityText(sev: RiskHeatmapRow['severity']): string {
  switch (sev) {
    case 'CRITICAL':
      return 'text-rose-400';
    case 'HIGH':
      return 'text-orange-300';
    case 'MEDIUM':
      return 'text-amber-300';
    default:
      return 'text-cyan-300';
  }
}

export const RiskHeatmapPanel: React.FC<RiskHeatmapPanelProps> = ({
  behavioralOverview,
  intelligenceOverview,
  incidents,
  attackRuns,
  resources,
  onNavigateModule,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | RiskHeatmapRow['severity']>('ALL');
  const [agentFilter, setAgentFilter] = useState<string>('ALL');
  const [entityFilter, setEntityFilter] = useState<'ALL' | RiskHeatmapRow['entityType']>('ALL');
  const [timeWindowMin, setTimeWindowMin] = useState<number>(1440);
  const [selectedRowId, setSelectedRowId] = useState<string | null>(null);

  const allRows = useMemo(
    () =>
      buildRiskHeatmapRows({
        behavioralOverview,
        intelligenceOverview,
        incidents,
        attackRuns,
        resources,
      }),
    [behavioralOverview, intelligenceOverview, incidents, attackRuns, resources]
  );

  const [workerAverageRisk, setWorkerAverageRisk] = useState<number | null>(null);

  useEffect(() => {
    const assessments = behavioralOverview?.agent_assessments ?? [];
    if (assessments.length === 0) {
      setWorkerAverageRisk(null);
      return;
    }
    const controller = new AbortController();
    const actors = assessments.map((a) => ({
      id: a.agent_id,
      priorTrustScore: Math.max(0, 100 - a.risk.risk_score),
      violationCount: a.risk.detection_status === 'CONFIRMED_VIOLATION' ? 1 : 0,
      confidentialAccessCount: a.anomaly_count ?? 0,
    }));

    void analyticsWorkerBridge
      .calculateRiskScores({ actors }, { priority: 'LOW', signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setWorkerAverageRisk(res.averageRisk);
        }
      })
      .catch(() => {
        // Non-blocking worker compute
      });

    return () => controller.abort();
  }, [behavioralOverview]);

  const distinctAgents = useMemo(() => {
    const ids = new Set<string>();
    for (const r of allRows) {
      if (r.agentId) ids.add(r.agentId);
    }
    return Array.from(ids).sort();
  }, [allRows]);

  const filteredRows = useMemo(() => {
    const cutoff = Date.now() - timeWindowMin * 60_000;
    return allRows.filter((row) => {
      if (severityFilter !== 'ALL' && row.severity !== severityFilter) return false;
      if (agentFilter !== 'ALL' && row.agentId !== agentFilter) return false;
      if (entityFilter !== 'ALL' && row.entityType !== entityFilter) return false;
      const ts = Date.parse(row.timestamp);
      if (!Number.isNaN(ts) && ts < cutoff) return false;
      return true;
    });
  }, [allRows, severityFilter, agentFilter, entityFilter, timeWindowMin]);

  const selectedRow =
    filteredRows.find((r) => r.id === selectedRowId) ?? filteredRows[0] ?? null;

  return (
    <div className="space-y-4">
      <div className="obsidian-glass rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="text-[11px] font-mono-tech text-cyan-400">
              Deterministic Backend Risk Scores · Zero Frontend Recalculation
            </p>
            <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
              Contextual Risk Heatmap
            </h2>
          </div>
          <span className="text-xs font-mono-tech text-slate-400 tabular-nums">
            {filteredRows.length} of {allRows.length} scored entities
            {workerAverageRisk !== null ? ` · Cohort Avg Risk ${workerAverageRisk}` : ''}
          </span>
        </div>

        {/* Interactive Filters: Severity, Agent, Entity Category, Time Window */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80">
          <select
            aria-label="Filter heatmap by severity"
            value={severityFilter}
            onChange={(e) =>
              setSeverityFilter(e.target.value as 'ALL' | RiskHeatmapRow['severity'])
            }
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            aria-label="Filter heatmap by agent"
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value="ALL">All Agents</option>
            {distinctAgents.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter heatmap by entity category"
            value={entityFilter}
            onChange={(e) =>
              setEntityFilter(e.target.value as 'ALL' | RiskHeatmapRow['entityType'])
            }
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value="ALL">All Entity Types</option>
            <option value="AGENT">Agents</option>
            <option value="RESOURCE">Resources</option>
            <option value="INCIDENT">Active Incidents</option>
            <option value="BEHAVIORAL_ANOMALY">Behavioral Anomalies</option>
            <option value="ATTACK_SIMULATION">Attack Simulations</option>
          </select>

          <select
            aria-label="Filter heatmap by time window"
            value={timeWindowMin}
            onChange={(e) => setTimeWindowMin(Number(e.target.value))}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
          >
            <option value={15}>Last 15 min</option>
            <option value={60}>Last 60 min</option>
            <option value={360}>Last 6 hours</option>
            <option value={1440}>Last 24 hours</option>
          </select>
        </div>
      </div>

      {/* Heatmap Matrix + Drill-Down Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 obsidian-glass rounded-2xl p-4 overflow-x-auto">
          {filteredRows.length === 0 ? (
            <p className="text-xs text-slate-400 py-10 text-center">
              No deterministic risk records match the active filter combination.
            </p>
          ) : (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Entity</th>
                  <th className="py-2 px-2 font-medium">Category</th>
                  <th className="py-2 px-2 font-medium text-right">Risk Score</th>
                  <th className="py-2 px-2 font-medium">Severity</th>
                  <th className="py-2 px-2 font-medium text-right">Confidence</th>
                  <th className="py-2 pl-2 font-medium">Coverage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredRows.map((row) => {
                  const isSelected = selectedRow?.id === row.id;
                  return (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedRowId(row.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/60'
                      }`}
                    >
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-slate-100 truncate max-w-[210px]">
                          {row.label}
                        </div>
                        <div className="text-[10px] font-mono-tech text-slate-500">
                          {row.entityType.replace(/_/g, ' ')} ·{' '}
                          {row.provenance === 'SYNTHETIC_DEMO_EVIDENCE' ? 'Synthetic' : 'Live'}
                        </div>
                      </td>
                      <td className="py-2.5 px-2 font-mono-tech text-[11px] text-slate-300 truncate max-w-[140px]">
                        {row.category.replace(/_/g, ' ')}
                      </td>
                      <td className="py-2.5 px-2 text-right">
                        <span
                          className={`inline-block px-2 py-0.5 rounded border font-mono-tech text-[11px] tabular-nums ${heatCellBg(
                            row.riskScore
                          )}`}
                        >
                          {row.riskScore}/100
                        </span>
                      </td>
                      <td
                        className={`py-2.5 px-2 font-mono-tech text-[11px] font-medium ${severityText(
                          row.severity
                        )}`}
                      >
                        {row.severity}
                      </td>
                      <td className="py-2.5 px-2 text-right font-mono-tech text-[11px] text-slate-300 tabular-nums">
                        {row.confidence !== null ? `${Math.round(row.confidence * 100)}%` : 'N/A'}
                      </td>
                      <td className="py-2.5 pl-2 font-mono-tech text-[11px] text-slate-400">
                        {row.evidenceCoverage}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Underlying Evidence Drill-Down */}
        <div className="obsidian-glass rounded-2xl p-4 space-y-3 text-xs">
          {selectedRow ? (
            <>
              <div>
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  Evidence Drill-Down
                </p>
                <h3 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                  {selectedRow.label}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">{selectedRow.scoreSource}</p>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/80">
                <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block">Risk Score</span>
                  <span className="font-mono-tech text-sm font-semibold text-slate-100 tabular-nums">
                    {selectedRow.riskScore}/100
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block">Severity</span>
                  <span className={`font-mono-tech text-sm font-semibold ${severityText(selectedRow.severity)}`}>
                    {selectedRow.severity}
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block">Confidence</span>
                  <span className="font-mono-tech text-sm font-semibold text-cyan-300 tabular-nums">
                    {selectedRow.confidence !== null
                      ? `${Math.round(selectedRow.confidence * 100)}%`
                      : 'Not reported'}
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block">Evidence Coverage</span>
                  <span className="font-mono-tech text-sm font-semibold text-slate-200">
                    {selectedRow.evidenceCoverage}
                  </span>
                </div>
              </div>

              <p className="text-slate-300 leading-relaxed">{selectedRow.detail}</p>

              <div className="pt-2 border-t border-slate-800/80 space-y-1">
                <p className="text-[11px] text-slate-400 font-medium">Referenced Record IDs</p>
                <p className="font-mono-tech text-[11px] text-slate-300 break-all">
                  {selectedRow.evidenceRefs.length > 0
                    ? selectedRow.evidenceRefs.join(', ')
                    : 'No external evidence IDs attached'}
                </p>
              </div>

              {onNavigateModule && (
                <button
                  type="button"
                  onClick={() => onNavigateModule(selectedRow.targetModule)}
                  className="w-full py-2 px-3 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-100 hover:bg-cyan-500/25 transition-colors flex items-center justify-center gap-1.5"
                >
                  <span>Inspect in Source Module</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              )}
            </>
          ) : (
            <p className="text-slate-500 py-8 text-center">
              Select a scored row to inspect its separate risk, severity, confidence, and evidence
              coverage metrics.
            </p>
          )}
        </div>
      </div>
    </div>
  );
};

export const RiskHeatmapPanelMemo = React.memo(RiskHeatmapPanel);
