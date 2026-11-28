import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowUpRight, CheckCircle2, ShieldQuestion } from 'lucide-react';
import type {
  AuditRecordOut,
  BehavioralAnomalyOut,
  IntelligenceOverviewOut,
  OracleEvidenceRecordOut,
  ProofLoopVerificationRecordOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../../types/api';
import type { AutonomousAgent, ModuleId } from '../../types/nexus';
import {
  buildEvidenceCorrelationGraph,
  type CorrelationGraphNode,
  type CorrelationGraphNodeType,
} from '../../services/commandCenterData';
import { analyticsWorkerBridge } from '../../workers/workerBridge';

interface EvidenceCorrelationGraphPanelProps {
  agents: AutonomousAgent[];
  unifiedEvents: UnifiedSecurityEventOut[];
  incidents: ThreatIncidentOut[];
  proofLoopRecords?: ProofLoopVerificationRecordOut[];
  oracleEvidence?: OracleEvidenceRecordOut[];
  auditRecords?: AuditRecordOut[];
  intelligenceOverview: IntelligenceOverviewOut | null;
  behavioralAnomalies: BehavioralAnomalyOut[];
  onNavigateModule?: (mod: ModuleId) => void;
}

const LANE_ORDER: CorrelationGraphNodeType[] = [
  'AGENT',
  'SECURITY_EVENT',
  'PHANTOMNET_INCIDENT',
  'BEHAVIORAL_ANOMALY',
  'UNIFIED_INTELLIGENCE',
  'PROOFLOOP_VERIFICATION',
  'AUDIT_RECORD',
  'ORACLE_EVIDENCE',
];

const LANE_LABELS: Record<CorrelationGraphNodeType, string> = {
  AGENT: 'Agent',
  SECURITY_EVENT: 'Security Event',
  PHANTOMNET_INCIDENT: 'Incident',
  BEHAVIORAL_ANOMALY: 'Behavioral',
  UNIFIED_INTELLIGENCE: 'Unified Intel',
  PROOFLOOP_VERIFICATION: 'ProofLoop',
  AUDIT_RECORD: 'Audit Log',
  ORACLE_EVIDENCE: 'Oracle Zero',
};

function nodeStroke(type: CorrelationGraphNodeType, isSynth: boolean): string {
  if (isSynth) return '#a855f7';
  switch (type) {
    case 'AGENT':
      return '#22d3ee';
    case 'SECURITY_EVENT':
      return '#38bdf8';
    case 'PHANTOMNET_INCIDENT':
      return '#f43f5e';
    case 'BEHAVIORAL_ANOMALY':
      return '#f59e0b';
    case 'UNIFIED_INTELLIGENCE':
      return '#818cf8';
    case 'PROOFLOOP_VERIFICATION':
      return '#10b981';
    case 'AUDIT_RECORD':
      return '#94a3b8';
    case 'ORACLE_EVIDENCE':
      return '#34d399';
  }
}

export const EvidenceCorrelationGraphPanel: React.FC<EvidenceCorrelationGraphPanelProps> = ({
  agents,
  unifiedEvents,
  incidents,
  proofLoopRecords = [],
  oracleEvidence = [],
  auditRecords = [],
  intelligenceOverview,
  behavioralAnomalies,
  onNavigateModule,
}) => {
  const [focusAgentId, setFocusAgentId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const graph = useMemo(
    () =>
      buildEvidenceCorrelationGraph({
        agents,
        unifiedEvents,
        incidents,
        proofLoopRecords,
        oracleEvidence,
        auditRecords,
        intelligenceOverview,
        behavioralAnomalies,
        focusAgentId: focusAgentId || null,
      }),
    [
      agents,
      unifiedEvents,
      incidents,
      proofLoopRecords,
      oracleEvidence,
      auditRecords,
      intelligenceOverview,
      behavioralAnomalies,
      focusAgentId,
    ]
  );

  const [graphMetrics, setGraphMetrics] = useState<{
    clusterCount: number;
    densityScore: number;
    isolatedCount: number;
  } | null>(null);

  useEffect(() => {
    if (graph.nodes.length === 0) {
      setGraphMetrics(null);
      return;
    }
    const controller = new AbortController();
    const nodes = graph.nodes.map((n) => ({
      id: n.id,
      label: n.label,
      kind: (n.nodeType === 'AGENT'
        ? 'agent'
        : n.nodeType === 'PHANTOMNET_INCIDENT'
        ? 'incident'
        : 'resource') as 'agent' | 'resource' | 'incident',
    }));
    const links = graph.edges.map((e) => ({
      source: e.source,
      target: e.target,
      weight: 1,
    }));

    void analyticsWorkerBridge
      .analyzeCorrelationGraph(
        { nodes, links },
        { priority: 'NORMAL', signal: controller.signal }
      )
      .then((res) => {
        if (!controller.signal.aborted) {
          setGraphMetrics({
            clusterCount: Object.keys(res.nodeClusters).length,
            densityScore: res.densityScore,
            isolatedCount: res.isolatedNodeIds.length,
          });
        }
      })
      .catch(() => {
        // Non-blocking worker telemetry
      });

    return () => controller.abort();
  }, [graph]);

  // Compute clean multi-column SVG coordinates
  const positioned = useMemo(() => {
    const byLane = new Map<CorrelationGraphNodeType, CorrelationGraphNode[]>();
    for (const lane of LANE_ORDER) byLane.set(lane, []);
    for (const node of graph.nodes) {
      byLane.get(node.nodeType)?.push(node);
    }

    const activeLanes = LANE_ORDER.filter((l) => (byLane.get(l)?.length ?? 0) > 0);
    const colWidth = 155;
    const rowHeight = 62;
    const paddingX = 20;
    const paddingY = 44;

    const coords = new Map<string, { x: number; y: number; node: CorrelationGraphNode }>();
    let maxRows = 1;
    activeLanes.forEach((lane, colIdx) => {
      const list = byLane.get(lane) ?? [];
      maxRows = Math.max(maxRows, list.length);
      list.forEach((node, rowIdx) => {
        coords.set(node.id, {
          x: paddingX + colIdx * colWidth,
          y: paddingY + rowIdx * rowHeight,
          node,
        });
      });
    });

    const width = Math.max(680, paddingX * 2 + activeLanes.length * colWidth);
    const height = Math.max(240, paddingY + maxRows * rowHeight + 24);
    return { coords, activeLanes, colWidth, paddingX, width, height };
  }, [graph.nodes]);

  const selectedNode =
    graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0] ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-[11px] font-mono-tech text-cyan-400">
            Cross-Module Evidence Correlation Graph
          </p>
          <p className="text-xs text-slate-400 mt-0.5">
            {graph.nodes.length} real nodes · {graph.edges.length} verified relationships ·{' '}
            {graph.missingReferences.length} unavailable reference
            {graph.missingReferences.length === 1 ? '' : 's'}
            {graphMetrics
              ? ` · ${graphMetrics.clusterCount} clusters (density ${graphMetrics.densityScore})`
              : ''}
          </p>
        </div>

        <select
          aria-label="Filter correlation graph by agent"
          value={focusAgentId}
          onChange={(e) => {
            setFocusAgentId(e.target.value);
            setSelectedNodeId(null);
          }}
          className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
        >
          <option value="">All Monitored Agents</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} ({a.id})
            </option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Interactive SVG Correlation Canvas */}
        <div className="lg:col-span-2 rounded-xl bg-slate-950/85 border border-slate-800 p-3 overflow-x-auto">
          {graph.nodes.length === 0 ? (
            <p className="text-xs text-slate-500 py-10 text-center">
              No correlated evidence records loaded yet. Authenticate as an operator and generate
              live gateway or simulation traffic to build the graph.
            </p>
          ) : (
            <svg
              width={positioned.width}
              height={positioned.height}
              viewBox={`0 0 ${positioned.width} ${positioned.height}`}
              role="img"
              aria-label="Cross-module evidence correlation graph"
              className="block"
            >
              {/* Lane Column Headers */}
              {positioned.activeLanes.map((lane, idx) => (
                <text
                  key={lane}
                  x={positioned.paddingX + idx * positioned.colWidth + 64}
                  y={22}
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="10"
                  fontFamily="monospace"
                >
                  {LANE_LABELS[lane]}
                </text>
              ))}

              {/* Relationship Edges */}
              {graph.edges.map((edge) => {
                const src = positioned.coords.get(edge.source);
                const dst = positioned.coords.get(edge.target);
                if (!src || !dst) return null;
                const isConnected =
                  selectedNode &&
                  (edge.source === selectedNode.id || edge.target === selectedNode.id);
                const x1 = src.x + 128;
                const y1 = src.y + 22;
                const x2 = dst.x;
                const y2 = dst.y + 22;
                const mx = (x1 + x2) / 2;
                return (
                  <path
                    key={edge.id}
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke={isConnected ? '#22d3ee' : '#334155'}
                    strokeWidth={isConnected ? 1.8 : 1}
                    strokeOpacity={isConnected ? 0.95 : 0.6}
                  />
                );
              })}

              {/* Nodes */}
              {Array.from(positioned.coords.values()).map(({ x, y, node }) => {
                const isSelected = selectedNode?.id === node.id;
                const stroke = nodeStroke(
                  node.nodeType,
                  node.provenance === 'SYNTHETIC_DEMO_EVIDENCE'
                );
                return (
                  <g
                    key={node.id}
                    transform={`translate(${x}, ${y})`}
                    onClick={() => setSelectedNodeId(node.id)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      width="128"
                      height="44"
                      rx="8"
                      fill={isSelected ? '#0f293a' : '#0b1220'}
                      stroke={stroke}
                      strokeWidth={isSelected ? 2 : 1.2}
                    />
                    <text
                      x="8"
                      y="17"
                      fill="#f1f5f9"
                      fontSize="10"
                      fontFamily="monospace"
                      fontWeight="600"
                    >
                      {node.label.slice(0, 17)}
                    </text>
                    <text x="8" y="33" fill="#94a3b8" fontSize="9">
                      {node.subtitle.slice(0, 20)}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        {/* Selected Node Detail + Honest Missing Reference Ledger */}
        <div className="space-y-3">
          <div className="rounded-xl bg-slate-900/75 border border-slate-800 p-4 space-y-2.5 text-xs">
            {selectedNode ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="text-[10px] font-mono-tech text-cyan-400">
                      {LANE_LABELS[selectedNode.nodeType]}
                    </p>
                    <h3 className="font-mono-tech text-sm font-semibold text-slate-100 mt-0.5 break-all">
                      {selectedNode.recordId}
                    </h3>
                  </div>
                  {selectedNode.integrityClaim === 'VERIFIED' ? (
                    <span className="text-[10px] font-mono-tech text-emerald-300 flex items-center gap-1 shrink-0">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      VERIFIED
                    </span>
                  ) : selectedNode.integrityClaim === 'FAILED' ? (
                    <span className="text-[10px] font-mono-tech text-rose-400 flex items-center gap-1 shrink-0">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      FAILED
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono-tech text-slate-400 flex items-center gap-1 shrink-0">
                      <ShieldQuestion className="w-3.5 h-3.5" />
                      NOT VERIFIED
                    </span>
                  )}
                </div>

                <p className="text-slate-300">{selectedNode.subtitle}</p>
                <div className="text-[11px] font-mono-tech text-slate-400 space-y-1 pt-2 border-t border-slate-800">
                  <div>Provenance: {selectedNode.provenance}</div>
                  <div>Severity: {selectedNode.severity}</div>
                  {selectedNode.timestamp && (
                    <div>Time: {new Date(selectedNode.timestamp).toISOString().slice(11, 19)} UTC</div>
                  )}
                  {Object.entries(selectedNode.metadata).map(([k, v]) => (
                    <div key={k}>
                      {k}: {String(v ?? 'N/A')}
                    </div>
                  ))}
                </div>

                {onNavigateModule && (
                  <button
                    type="button"
                    onClick={() => onNavigateModule(selectedNode.targetModule)}
                    className="w-full mt-2 py-1.5 px-3 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-100 hover:bg-cyan-500/25 transition-colors flex items-center justify-center gap-1.5"
                  >
                    <span>Open in {LANE_LABELS[selectedNode.nodeType]} View</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </>
            ) : (
              <p className="text-slate-500 text-center py-6">
                Select any node in the graph to inspect its record ID, integrity claim, and
                metadata.
              </p>
            )}
          </div>

          {/* Honest Missing / Unavailable References Panel */}
          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-200">Unavailable References</span>
              <span className="font-mono-tech text-[11px] text-amber-300 tabular-nums">
                {graph.missingReferences.length}
              </span>
            </div>
            {graph.missingReferences.length === 0 ? (
              <p className="text-[11px] text-slate-400">
                All linked references in this correlation view resolved against loaded backend
                records.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-40 overflow-y-auto">
                {graph.missingReferences.slice(0, 8).map((ref, idx) => (
                  <div
                    key={`${ref.fromNodeId}-${ref.expectedRecordId}-${idx}`}
                    className="p-2 rounded-lg bg-amber-950/25 border border-amber-500/30 text-[11px]"
                  >
                    <div className="font-mono-tech text-amber-200 truncate">
                      {ref.expectedType}: {ref.expectedRecordId}
                    </div>
                    <div className="text-slate-400 mt-0.5">{ref.reason}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export const EvidenceCorrelationGraphPanelMemo = React.memo(EvidenceCorrelationGraphPanel);
