import type {
  AgentRuntimeMessageOut,
  AgentRuntimeTaskOut,
  AttackModuleActivationStatus,
  AttackModuleName,
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAgentAssessmentOut,
  BehavioralAnomalyOut,
  BehavioralDetectionStatus,
  BehavioralOverviewOut,
  IntelligenceOverviewOut,
  OracleEvidenceRecordOut,
  ProofLoopVerificationRecordOut,
  ThreatEventOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../types/api';
import type { AutonomousAgent, EnterpriseResource } from '../types/nexus';

// ============================================================================
// Stage 4D Pure Read-Only Visualization Models & Builders
// Never mutates state, never invents records, never recalculates risk scores.
// ============================================================================

export type EvidenceProvenanceBadge =
  | 'LIVE_BACKEND_EVIDENCE'
  | 'SYNTHETIC_DEMO_EVIDENCE';

export type DataFreshnessState = 'FRESH' | 'STALE' | 'UNAVAILABLE';

export const CORE_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
] as const;

export type AgentVisualState =
  | 'NORMAL'
  | 'SUSPICIOUS'
  | 'HIGH_RISK_BEHAVIOR'
  | 'CONFIRMED_POLICY_VIOLATION'
  | 'SUSPENDED_OR_CONTAINED'
  | 'SYNTHETIC_DEMO_ACTIVITY';

export interface UniverseConnectionModel {
  id: string;
  kind: 'DATA_ACCESS' | 'DELEGATION' | 'AGENT_INTERACTION' | 'SECURITY_EVENT' | 'THREAT_VECTOR';
  sourceKind: 'agent' | 'resource';
  sourceId: string;
  sourceLabel: string;
  targetKind: 'agent' | 'resource';
  targetId: string;
  targetLabel: string;
  label: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  suspicious: boolean;
  isSyntheticDemo: boolean;
  provenance: EvidenceProvenanceBadge;
  timestamp: string | null;
  recordIds: string[];
  detail: string;
}

export interface UniverseThreatBeaconModel {
  id: string;
  incidentId: string;
  agentId: string;
  agentName: string;
  resourceCode: string | null;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: string;
  title: string;
  riskScore: number;
  isSyntheticDemo: boolean;
  provenance: EvidenceProvenanceBadge;
  detectedAt: string;
}

export interface ObservatoryEventItem {
  id: string;
  timestamp: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  agentId: string | null;
  agentName: string;
  resourceOrDestination: string;
  detectionSource:
    | 'PHANTOMNET'
    | 'UNIFIED_INTELLIGENCE'
    | 'ATTACK_SIMULATION'
    | 'BEHAVIORAL_INTELLIGENCE'
    | 'PROOFLOOP'
    | 'ORACLE_ZERO'
    | 'DELEGATE_ZERO'
    | 'DATASHADOW';
  decision: string;
  provenance: EvidenceProvenanceBadge;
  isSyntheticDemo: boolean;
  summary: string;
  incidentId: string | null;
  proofloopId: string | null;
  oracleEvidenceId: string | null;
  auditRecordId: string | null;
  simulationRunId: string | null;
  anomalyId: string | null;
}

export type AttackPathStepKind =
  | 'ATTACKER'
  | 'TARGET_AGENT'
  | 'TARGET_RESOURCE'
  | 'ACCESS_ATTEMPT'
  | 'AUTHORIZATION_DECISION'
  | 'THREAT_DETECTION'
  | 'CONTAINMENT_ACTION'
  | 'VERIFICATION'
  | 'EVIDENCE_GENERATION';

export interface AttackPathNodeModel {
  id: string;
  order: number;
  kind: AttackPathStepKind;
  label: string;
  module: AttackModuleName;
  activationStatus: AttackModuleActivationStatus;
  outcome: string;
  detail: string;
  timestamp: string | null;
  recordIds: string[];
  active: boolean;
}

export interface AttackReplayStepModel {
  stepIndex: number;
  timestamp: string;
  label: string;
  module: AttackModuleName;
  status: string;
  decision: 'ALLOW' | 'DENY' | null;
  detail: string;
  requestId: string | null;
  evidenceId: string | null;
  isAttackMarker: boolean;
  isContainmentMarker: boolean;
  isVerificationMarker: boolean;
  isEvidenceMarker: boolean;
}

export interface AttackPathModel {
  runId: string;
  scenarioId: string;
  scenarioTitle: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  provenance: 'SYNTHETIC_DEMO_EVIDENCE';
  startedAt: string;
  completedAt: string;
  durationMs: number;
  nodes: AttackPathNodeModel[];
  replaySteps: AttackReplayStepModel[];
  moduleActivations: AttackSimulationRunOut['module_activations'];
}

export interface RiskHeatmapRow {
  id: string;
  entityType: 'AGENT' | 'RESOURCE' | 'INCIDENT' | 'BEHAVIORAL_ANOMALY' | 'ATTACK_SIMULATION';
  entityId: string;
  label: string;
  agentId: string | null;
  category: string;
  riskScore: number; // Strictly deterministic backend score — never recalculated in frontend
  scoreSource: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number | null; // 0..1 when provided by backend, else null
  evidenceCoverage: string;
  provenance: EvidenceProvenanceBadge;
  timestamp: string;
  detail: string;
  evidenceRefs: string[];
  targetModule: 'agents' | 'datashadow' | 'phantomnet' | 'analytics' | 'simulation' | 'evidence';
}

export type CorrelationGraphNodeType =
  | 'AGENT'
  | 'SECURITY_EVENT'
  | 'PHANTOMNET_INCIDENT'
  | 'PROOFLOOP_VERIFICATION'
  | 'ORACLE_EVIDENCE'
  | 'AUDIT_RECORD'
  | 'UNIFIED_INTELLIGENCE'
  | 'BEHAVIORAL_ANOMALY';

export interface CorrelationGraphNode {
  id: string;
  nodeType: CorrelationGraphNodeType;
  recordId: string;
  label: string;
  subtitle: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  provenance: EvidenceProvenanceBadge;
  integrityClaim: 'VERIFIED' | 'FAILED' | 'NOT_VERIFIED';
  timestamp: string | null;
  targetModule: 'agents' | 'phantomnet' | 'proofloop' | 'evidence' | 'analytics';
  metadata: Record<string, string | number | boolean | null>;
}

export interface CorrelationGraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

export interface MissingEvidenceReference {
  fromNodeId: string;
  fromRecordId: string;
  expectedType: CorrelationGraphNodeType;
  expectedRecordId: string;
  reason: string;
}

export interface EvidenceCorrelationGraphModel {
  nodes: CorrelationGraphNode[];
  edges: CorrelationGraphEdge[];
  missingReferences: MissingEvidenceReference[];
  verifiedIntegrityAvailable: boolean;
  generatedAt: string;
}

/**
 * Evaluates backend sync freshness honestly without hiding stale states.
 */
export function computeDataFreshness(
  backendStatus: 'connecting' | 'connected' | 'offline',
  lastSyncedAt: string | null,
  nowMs: number = Date.now(),
  staleThresholdMs: number = 45_000
): { state: DataFreshnessState; ageSeconds: number | null; label: string } {
  if (backendStatus === 'offline') {
    return {
      state: 'UNAVAILABLE',
      ageSeconds: null,
      label: 'Backend Unavailable',
    };
  }
  if (!lastSyncedAt) {
    return {
      state: backendStatus === 'connecting' ? 'FRESH' : 'UNAVAILABLE',
      ageSeconds: null,
      label: backendStatus === 'connecting' ? 'Connecting...' : 'No Sync Recorded',
    };
  }
  const parsed = Date.parse(lastSyncedAt);
  if (Number.isNaN(parsed)) {
    return { state: 'UNAVAILABLE', ageSeconds: null, label: 'Invalid Sync Timestamp' };
  }
  const ageMs = Math.max(0, nowMs - parsed);
  const ageSeconds = Math.round(ageMs / 1000);
  if (ageMs > staleThresholdMs) {
    return {
      state: 'STALE',
      ageSeconds,
      label: `Stale (${ageSeconds}s since sync)`,
    };
  }
  return {
    state: 'FRESH',
    ageSeconds,
    label: ageSeconds < 5 ? 'Synced just now' : `Synced ${ageSeconds}s ago`,
  };
}

/**
 * Derives an honest 3D visual state for an agent strictly from authoritative status,
 * behavioral detection status, and confirmed violations.
 * NEVER infers compromise solely from a high risk score.
 */
export function deriveAgentVisualState(params: {
  agent: AutonomousAgent;
  behavioralStatus?: BehavioralDetectionStatus;
  hasActivePolicyViolation?: boolean;
  isSyntheticActor?: boolean;
}): { state: AgentVisualState; label: string; cautionNote: string } {
  const { agent, behavioralStatus, hasActivePolicyViolation, isSyntheticActor } = params;

  if (agent.status === 'quarantined') {
    return {
      state: 'SUSPENDED_OR_CONTAINED',
      label: 'Suspended / Contained',
      cautionNote: 'Authoritative containment or suspension is active in DELEGATE ZERO / PHANTOMNET.',
    };
  }
  if (isSyntheticActor || agent.id.startsWith('SIM-AGT-') || behavioralStatus === 'SYNTHETIC_DEMO_ACTIVITY') {
    return {
      state: 'SYNTHETIC_DEMO_ACTIVITY',
      label: 'Synthetic Demo Activity',
      cautionNote: 'Activity originates from controlled synthetic simulation or seeded demo fixtures.',
    };
  }
  if (behavioralStatus === 'CONFIRMED_VIOLATION' || hasActivePolicyViolation) {
    return {
      state: 'CONFIRMED_POLICY_VIOLATION',
      label: 'Confirmed Policy Violation',
      cautionNote: 'Backed by an explicit DENY / PHANTOMNET policy violation record.',
    };
  }
  if (behavioralStatus === 'HIGH_RISK') {
    return {
      state: 'HIGH_RISK_BEHAVIOR',
      label: 'High-Risk Behavior (Unconfirmed)',
      cautionNote: 'Elevated deterministic behavioral score — review evidence before concluding compromise.',
    };
  }
  if (agent.status === 'suspicious' || behavioralStatus === 'SUSPICIOUS') {
    return {
      state: 'SUSPICIOUS',
      label: 'Suspicious Activity',
      cautionNote: 'Anomalous pattern flagged for analyst review; not a confirmed compromise.',
    };
  }
  return {
    state: 'NORMAL',
    label: 'Normal Activity',
    cautionNote: 'Within authorized permissions and expected operational profile.',
  };
}

/**
 * Builds real 3D Universe connections (data-access paths, delegation/interaction edges,
 * and active threat vectors) exclusively from actual loaded state.
 */
export function buildUniverseConnections(params: {
  agents: AutonomousAgent[];
  resources: EnterpriseResource[];
  behavioralOverview: BehavioralOverviewOut | null;
  incidents: ThreatIncidentOut[];
  unifiedEvents: UnifiedSecurityEventOut[];
  runtimeMessages?: AgentRuntimeMessageOut[];
  runtimeTasks?: AgentRuntimeTaskOut[];
}): {
  connections: UniverseConnectionModel[];
  threatBeacons: UniverseThreatBeaconModel[];
} {
  const {
    agents,
    resources,
    behavioralOverview,
    incidents,
    unifiedEvents,
    runtimeMessages = [],
    runtimeTasks = [],
  } = params;
  const agentMap = new Map(agents.map((a) => [a.id, a]));
  const resById = new Map(resources.map((r) => [r.id, r]));
  const connections: UniverseConnectionModel[] = [];
  const seenEdgeKeys = new Set<string>();

  // 1. Authorized & observed agent -> resource data-access pathways
  for (const agent of agents) {
    for (const resId of agent.connectedResources) {
      const res = resById.get(resId);
      if (!res) continue;
      const key = `data:${agent.id}->${res.id}`;
      if (seenEdgeKeys.has(key)) continue;
      seenEdgeKeys.add(key);

      const relatedEv = unifiedEvents.find(
        (e) => e.agent_id === agent.id && e.resource_code === res.id
      );
      const suspicious =
        agent.status === 'quarantined' || agent.status === 'suspicious' || res.isDecoy;
      const isSynth = Boolean(relatedEv?.is_synthetic_demo || agent.id.startsWith('SIM-AGT-'));
      connections.push({
        id: key,
        kind: res.isDecoy ? 'THREAT_VECTOR' : 'DATA_ACCESS',
        sourceKind: 'agent',
        sourceId: agent.id,
        sourceLabel: agent.name,
        targetKind: 'resource',
        targetId: res.id,
        targetLabel: res.name,
        label: res.isDecoy ? 'Decoy Trap Vector' : 'Data-Access Path',
        severity: res.isDecoy ? 'CRITICAL' : suspicious ? 'HIGH' : 'INFO',
        suspicious,
        isSyntheticDemo: isSynth,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        timestamp: relatedEv?.timestamp ?? null,
        recordIds: relatedEv ? [relatedEv.event_id, relatedEv.request_id ?? ''].filter(Boolean) : [],
        detail: relatedEv
          ? relatedEv.summary
          : `${agent.name} has an authorized/mapped pathway to ${res.name} (${res.classification.toUpperCase()}).`,
      });
    }
  }

  // 2. Stage 4C real cross-agent interaction & delegation edges
  if (behavioralOverview?.interaction_graph.edges) {
    for (const edge of behavioralOverview.interaction_graph.edges) {
      if (!agentMap.has(edge.source_agent_id) || !agentMap.has(edge.target_agent_id)) {
        continue;
      }
      const key = `beh:${edge.edge_id}`;
      if (seenEdgeKeys.has(key)) continue;
      seenEdgeKeys.add(key);

      connections.push({
        id: key,
        kind: edge.interaction_type === 'DELEGATION' ? 'DELEGATION' : 'AGENT_INTERACTION',
        sourceKind: 'agent',
        sourceId: edge.source_agent_id,
        sourceLabel: edge.source_agent_name,
        targetKind: 'agent',
        targetId: edge.target_agent_id,
        targetLabel: edge.target_agent_name,
        label: edge.interaction_type.replace(/_/g, ' '),
        severity: edge.suspicious ? 'HIGH' : 'INFO',
        suspicious: edge.suspicious,
        isSyntheticDemo: edge.is_synthetic_demo,
        provenance: edge.is_synthetic_demo
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'LIVE_BACKEND_EVIDENCE',
        timestamp: behavioralOverview.generated_at,
        recordIds: edge.evidence_ids,
        detail: `${edge.source_agent_name} ↔ ${edge.target_agent_name} via ${edge.interaction_type} (${edge.weight} event${edge.weight === 1 ? '' : 's'}).`,
      });
    }
  }

  // 2b. Live Phase B/D signed A2A communications between registered agents
  for (const msg of runtimeMessages.slice(0, 24)) {
    const srcAgent = agentMap.get(msg.senderAgentId);
    const dstAgent = agentMap.get(msg.recipientAgentId);
    if (!srcAgent || !dstAgent) continue;
    const key = `a2a:${msg.senderAgentId}->${msg.recipientAgentId}:${msg.decision}`;
    if (seenEdgeKeys.has(key)) continue;
    seenEdgeKeys.add(key);
    const isRejected = msg.decision === 'DENY' || msg.routingStatus === 'REJECTED';
    const isSynth =
      msg.senderAgentId.startsWith('SIM-AGT-') ||
      msg.recipientAgentId.startsWith('SIM-AGT-');
    connections.push({
      id: key,
      kind: isRejected
        ? 'SECURITY_EVENT'
        : msg.messageType.includes('TASK') || msg.delegationId
        ? 'DELEGATION'
        : 'AGENT_INTERACTION',
      sourceKind: 'agent',
      sourceId: srcAgent.id,
      sourceLabel: srcAgent.name,
      targetKind: 'agent',
      targetId: dstAgent.id,
      targetLabel: dstAgent.name,
      label: isRejected ? `A2A Blocked (${msg.trustDecision})` : `Signed A2A (${msg.messageType})`,
      severity: isRejected ? 'HIGH' : 'INFO',
      suspicious: isRejected,
      isSyntheticDemo: isSynth,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      timestamp: msg.timestamp,
      recordIds: [msg.messageId, msg.oracleEvidenceId ?? ''].filter(Boolean),
      detail: msg.reason,
    });
  }

  // 2c. Live Coordinator multi-agent task delegation edges
  for (const task of runtimeTasks.slice(0, 12)) {
    const parentAgent = agentMap.get(task.agentId);
    if (!parentAgent || task.subtaskSummaries.length === 0) continue;
    for (const sub of task.subtaskSummaries) {
      const childAgent = agentMap.get(sub.assignedAgentId);
      if (!childAgent || childAgent.id === parentAgent.id) continue;
      const key = `deleg:${parentAgent.id}->${childAgent.id}`;
      if (seenEdgeKeys.has(key)) continue;
      seenEdgeKeys.add(key);
      const isDenied = !sub.a2aVerified || sub.status === 'FAILED';
      connections.push({
        id: key,
        kind: 'DELEGATION',
        sourceKind: 'agent',
        sourceId: parentAgent.id,
        sourceLabel: parentAgent.name,
        targetKind: 'agent',
        targetId: childAgent.id,
        targetLabel: childAgent.name,
        label: `Task Delegation (${sub.status})`,
        severity: isDenied ? 'HIGH' : 'INFO',
        suspicious: isDenied,
        isSyntheticDemo: false,
        provenance: 'LIVE_BACKEND_EVIDENCE',
        timestamp: task.updatedAt,
        recordIds: [task.taskId, sub.subtaskId, sub.a2aMessageId ?? ''].filter(Boolean),
        detail: sub.objective,
      });
    }
  }

  // 3. Active PHANTOMNET incident vectors & 3D threat beacons
  const threatBeacons: UniverseThreatBeaconModel[] = [];
  for (const inc of incidents) {
    const isActive = inc.status !== 'RESOLVED' && inc.status !== 'FALSE_POSITIVE';
    if (!isActive) continue;
    const isSynth = Boolean(inc.is_demo_data || inc.agent_id.startsWith('SIM-AGT-'));
    const matchedEvent = unifiedEvents.find(
      (e) =>
        e.evidence_refs.incident_id === inc.incident_id ||
        inc.related_event_ids.includes(e.source_record_id) ||
        (e.agent_id === inc.agent_id && Boolean(e.resource_code))
    );
    const resourceCode = matchedEvent?.resource_code ?? null;

    if (agentMap.has(inc.agent_id)) {
      threatBeacons.push({
        id: `beacon:${inc.incident_id}`,
        incidentId: inc.incident_id,
        agentId: inc.agent_id,
        agentName: inc.agent_name,
        resourceCode,
        severity: inc.severity,
        status: inc.status,
        title: inc.title,
        riskScore: inc.threat_score,
        isSyntheticDemo: isSynth,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        detectedAt: inc.updated_at || inc.created_at,
      });

      if (resourceCode && resById.has(resourceCode)) {
        const key = `inc:${inc.incident_id}:${resourceCode}`;
        if (!seenEdgeKeys.has(key)) {
          seenEdgeKeys.add(key);
          connections.push({
            id: key,
            kind: 'SECURITY_EVENT',
            sourceKind: 'agent',
            sourceId: inc.agent_id,
            sourceLabel: inc.agent_name,
            targetKind: 'resource',
            targetId: resourceCode,
            targetLabel: resById.get(resourceCode)?.name ?? resourceCode,
            label: `Incident ${inc.incident_id}`,
            severity: inc.severity,
            suspicious: true,
            isSyntheticDemo: isSynth,
            provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
            timestamp: inc.updated_at || inc.created_at,
            recordIds: [inc.incident_id, ...inc.related_event_ids.slice(0, 3)],
            detail: inc.description || inc.title,
          });
        }
      }
    }
  }

  return { connections, threatBeacons };
}

/**
 * Merges real events from PHANTOMNET, Stage 4A Unified Intelligence, Stage 4B Simulations,
 * Stage 4C Behavioral Anomalies, and Audit records into one chronological Observatory feed.
 */
export function buildObservatoryEvents(params: {
  unifiedEvents: UnifiedSecurityEventOut[];
  phantomThreatEvents: ThreatEventOut[];
  attackRuns: AttackSimulationRunOut[];
  behavioralAnomalies: BehavioralAnomalyOut[];
  auditRecords?: AuditRecordOut[];
}): ObservatoryEventItem[] {
  const {
    unifiedEvents,
    phantomThreatEvents,
    attackRuns,
    behavioralAnomalies,
    auditRecords = [],
  } = params;

  const items: ObservatoryEventItem[] = [];
  const seenIds = new Set<string>();

  const pushUnique = (item: ObservatoryEventItem) => {
    if (seenIds.has(item.id)) return;
    seenIds.add(item.id);
    items.push(item);
  };

  // 1. Stage 4A Unified Intelligence events (covers DELEGATE ZERO, DATASHADOW, PHANTOMNET, PROOFLOOP, ORACLE ZERO)
  for (const ev of unifiedEvents) {
    const isSynth = Boolean(ev.is_synthetic_demo);
    pushUnique({
      id: `ui:${ev.event_id}`,
      timestamp: ev.timestamp,
      severity: ev.severity,
      agentId: ev.agent_id,
      agentName: ev.agent_name ?? ev.agent_id ?? 'System',
      resourceOrDestination: ev.destination
        ? `${ev.resource_code ?? 'Resource'} → ${ev.destination}`
        : ev.resource_code ?? ev.source_module,
      detectionSource:
        ev.source_module === 'PROOFLOOP'
          ? 'PROOFLOOP'
          : ev.source_module === 'ORACLE_ZERO'
          ? 'ORACLE_ZERO'
          : ev.source_module === 'PHANTOMNET'
          ? 'PHANTOMNET'
          : ev.source_module === 'DATASHADOW'
          ? 'DATASHADOW'
          : ev.source_module === 'DELEGATE_ZERO'
          ? 'DELEGATE_ZERO'
          : 'UNIFIED_INTELLIGENCE',
      decision: ev.deterministic_decision,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      isSyntheticDemo: isSynth,
      summary: ev.summary,
      incidentId: ev.evidence_refs.incident_id,
      proofloopId: ev.evidence_refs.proofloop_verification_id,
      oracleEvidenceId: ev.evidence_refs.oracle_evidence_id,
      auditRecordId: ev.evidence_refs.audit_record_id,
      simulationRunId: null,
      anomalyId: null,
    });
  }

  // 2. PHANTOMNET Threat Signals (when not already emitted in unified events)
  for (const te of phantomThreatEvents) {
    const isSynth = Boolean(te.is_demo_data);
    const metaDest = typeof te.metadata?.destination === 'string' ? te.metadata.destination : null;
    const metaInc = typeof te.metadata?.incident_id === 'string' ? te.metadata.incident_id : null;
    const metaDecision = typeof te.metadata?.decision === 'string' ? te.metadata.decision : 'FLAGGED';
    pushUnique({
      id: `pn:${te.event_id}`,
      timestamp: te.created_at,
      severity: te.raw_severity,
      agentId: te.agent_id,
      agentName: te.agent_name,
      resourceOrDestination: metaDest
        ? `${te.resource_code || 'Target'} → ${metaDest}`
        : te.resource_code || 'PHANTOMNET',
      detectionSource: 'PHANTOMNET',
      decision: metaDecision,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      isSyntheticDemo: isSynth,
      summary: te.description || te.title || `${te.signal_type} (weight ${te.base_weight})`,
      incidentId: metaInc,
      proofloopId: null,
      oracleEvidenceId: null,
      auditRecordId: null,
      simulationRunId: null,
      anomalyId: null,
    });
  }

  // 3. Stage 4B Attack Simulation run live events (strictly SYNTHETIC_DEMO_EVIDENCE)
  for (const run of attackRuns) {
    for (const le of run.live_events) {
      pushUnique({
        id: `sim:${run.run_id}:${le.event_id}`,
        timestamp: le.timestamp,
        severity: le.severity,
        agentId: run.attacker.agent_id,
        agentName: run.attacker.agent_name,
        resourceOrDestination: run.target.destination
          ? `${run.target.resource_code} → ${run.target.destination}`
          : run.target.resource_code,
        detectionSource: 'ATTACK_SIMULATION',
        decision: run.authorization_outcome.final_decision,
        provenance: 'SYNTHETIC_DEMO_EVIDENCE',
        isSyntheticDemo: true,
        summary: `[${run.scenario_id}] ${le.summary}`,
        incidentId: run.evidence_refs.incident_ids[0] ?? null,
        proofloopId: run.evidence_refs.proofloop_verification_ids[0] ?? null,
        oracleEvidenceId: run.evidence_refs.oracle_evidence_ids[0] ?? null,
        auditRecordId: run.evidence_refs.audit_record_ids[0] ?? null,
        simulationRunId: run.run_id,
        anomalyId: null,
      });
    }
  }

  // 4. Stage 4C Behavioral Intelligence Anomalies
  for (const anm of behavioralAnomalies) {
    const isSynth = Boolean(anm.is_synthetic_demo);
    const incRef = anm.evidence_references.find((r) => r.ref_type === 'INCIDENT')?.record_id ?? null;
    const plRef =
      anm.evidence_references.find((r) => r.ref_type === 'PROOFLOOP_VERIFICATION')?.record_id ??
      null;
    const orRef =
      anm.evidence_references.find((r) => r.ref_type === 'ORACLE_EVIDENCE')?.record_id ?? null;
    const audRef =
      anm.evidence_references.find((r) => r.ref_type === 'AUDIT_RECORD')?.record_id ?? null;

    pushUnique({
      id: `beh:${anm.anomaly_id}`,
      timestamp: anm.detected_at,
      severity: anm.severity,
      agentId: anm.agent_id,
      agentName: anm.agent_name,
      resourceOrDestination: anm.category.replace(/_/g, ' '),
      detectionSource: 'BEHAVIORAL_INTELLIGENCE',
      decision: 'FLAGGED',
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      isSyntheticDemo: isSynth,
      summary: anm.observed_behavior,
      incidentId: incRef,
      proofloopId: plRef,
      oracleEvidenceId: orRef,
      auditRecordId: audRef,
      simulationRunId: anm.simulation_run_id,
      anomalyId: anm.anomaly_id,
    });
  }

  // 5. Fallback Audit records if observatory is otherwise sparse (never fabricate)
  for (const aud of auditRecords) {
    const isSynth = Boolean(
      aud.request_id === 'REQ-INIT-001' ||
        (aud.agent_id && aud.agent_id.startsWith('SIM-AGT-'))
    );
    pushUnique({
      id: `aud:${aud.id}`,
      timestamp: aud.created_at,
      severity:
        aud.severity === 'CRITICAL'
          ? 'CRITICAL'
          : aud.severity === 'WARNING'
          ? 'HIGH'
          : 'INFO',
      agentId: aud.agent_id,
      agentName: aud.agent_name,
      resourceOrDestination: aud.resource_name,
      detectionSource: 'ORACLE_ZERO',
      decision: aud.decision,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      isSyntheticDemo: isSynth,
      summary: aud.summary,
      incidentId: null,
      proofloopId: null,
      oracleEvidenceId: null,
      auditRecordId: aud.id,
      simulationRunId: null,
      anomalyId: null,
    });
  }

  return items.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
}

/**
 * Transforms a completed Stage 4B AttackSimulationRunOut into an ordered Attack Path
 * and synchronized Replay Timeline. Strictly reflects actual module_activations:
 * NOT_TRIGGERED / NOT_APPLICABLE modules remain visually inactive (active: false).
 */
export function buildAttackPathModel(run: AttackSimulationRunOut): AttackPathModel {
  const modMap = new Map(run.module_activations.map((m) => [m.module, m]));
  const getMod = (mod: AttackModuleName) =>
    modMap.get(mod) ?? {
      module: mod,
      status: 'NOT_TRIGGERED' as AttackModuleActivationStatus,
      outcome: 'NOT_TRIGGERED',
      detail: 'Module was not triggered during this attack run.',
      record_ids: [],
    };

  const gw = getMod('SECURITY_GATEWAY');
  const dz = getMod('DELEGATE_ZERO');
  const ds = getMod('DATASHADOW');
  const pn = getMod('PHANTOMNET');
  const pl = getMod('PROOFLOOP');
  const oz = getMod('ORACLE_ZERO');

  const containmentTriggered =
    run.containment_outcome.status === 'CONTAINED_BY_POLICY' ||
    run.containment_outcome.status === 'CONTAINED_CONTROLLED_SIMULATION' ||
    run.containment_outcome.status === 'RELEASED_ON_RESET';

  const containmentStatus: AttackModuleActivationStatus = containmentTriggered
    ? 'EXECUTED'
    : run.containment_outcome.status === 'NOT_APPLICABLE'
    ? 'NOT_APPLICABLE'
    : 'NOT_TRIGGERED';

  const firstStageTs = run.stages[0]?.timestamp ?? run.started_at;
  const stageByModule = (mod: AttackModuleName) =>
    run.stages.find((s) => s.module === mod)?.timestamp ?? null;

  const nodes: AttackPathNodeModel[] = [
    {
      id: `${run.run_id}:attacker`,
      order: 1,
      kind: 'ATTACKER',
      label: 'Synthetic Attacker',
      module: 'DELEGATE_ZERO',
      activationStatus: 'EXECUTED',
      outcome: run.attacker.agent_id,
      detail: `${run.attacker.agent_name} (${run.attacker.role}) — ${run.attacker.initial_status} → ${run.attacker.final_status}`,
      timestamp: run.started_at,
      recordIds: [run.attacker.agent_id, ...run.auxiliary_synthetic_agent_ids],
      active: true,
    },
    {
      id: `${run.run_id}:target_agent`,
      order: 2,
      kind: 'TARGET_AGENT',
      label: 'Target Identity',
      module: 'DELEGATE_ZERO',
      activationStatus: run.target.impersonated_agent_id ? 'EXECUTED' : dz.status,
      outcome: run.target.impersonated_agent_id ?? run.attacker.agent_id,
      detail: run.target.impersonated_agent_id
        ? `Impersonation target: ${run.target.impersonated_agent_id}`
        : `Direct actor session under ${run.attacker.agent_id}`,
      timestamp: firstStageTs,
      recordIds: run.target.impersonated_agent_id
        ? [run.target.impersonated_agent_id]
        : [run.attacker.agent_id],
      active: Boolean(run.target.impersonated_agent_id) || dz.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:target_resource`,
      order: 3,
      kind: 'TARGET_RESOURCE',
      label: 'Target Resource',
      module: 'DATASHADOW',
      activationStatus: ds.status,
      outcome: run.target.resource_code,
      detail: `${run.target.resource_name} (${run.target.classification})${
        run.target.destination ? ` → ${run.target.destination}` : ''
      }`,
      timestamp: stageByModule('DATASHADOW') ?? firstStageTs,
      recordIds: run.evidence_refs.data_event_ids,
      active: ds.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:access_attempt`,
      order: 4,
      kind: 'ACCESS_ATTEMPT',
      label: 'Access Attempt',
      module: 'SECURITY_GATEWAY',
      activationStatus: gw.status,
      outcome: `${run.target.action.toUpperCase()} ${run.target.resource_code}`,
      detail: gw.detail,
      timestamp: stageByModule('SECURITY_GATEWAY') ?? firstStageTs,
      recordIds: run.evidence_refs.request_ids,
      active: gw.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:authorization`,
      order: 5,
      kind: 'AUTHORIZATION_DECISION',
      label: 'Authorization Decision',
      module: 'DELEGATE_ZERO',
      activationStatus: dz.status,
      outcome: run.authorization_outcome.final_decision,
      detail: run.authorization_outcome.reason,
      timestamp: stageByModule('DELEGATE_ZERO') ?? firstStageTs,
      recordIds: run.authorization_outcome.policy_triggered
        ? [run.authorization_outcome.policy_triggered]
        : [],
      active: dz.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:threat_detection`,
      order: 6,
      kind: 'THREAT_DETECTION',
      label: 'Threat Detection',
      module: 'PHANTOMNET',
      activationStatus: pn.status,
      outcome: pn.status === 'EXECUTED' ? pn.outcome : pn.status,
      detail: pn.detail,
      timestamp: stageByModule('PHANTOMNET'),
      recordIds: [...run.evidence_refs.threat_event_ids, ...run.evidence_refs.incident_ids],
      active: pn.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:containment`,
      order: 7,
      kind: 'CONTAINMENT_ACTION',
      label: 'Containment Action',
      module: 'PHANTOMNET',
      activationStatus: containmentStatus,
      outcome: run.containment_outcome.status,
      detail: run.containment_outcome.reason,
      timestamp: containmentTriggered ? run.completed_at : null,
      recordIds: run.evidence_refs.containment_action_ids,
      active: containmentStatus === 'EXECUTED',
    },
    {
      id: `${run.run_id}:verification`,
      order: 8,
      kind: 'VERIFICATION',
      label: 'PROOFLOOP Verification',
      module: 'PROOFLOOP',
      activationStatus: pl.status,
      outcome: pl.status === 'EXECUTED' ? pl.outcome : pl.status,
      detail: pl.detail,
      timestamp: stageByModule('PROOFLOOP'),
      recordIds: run.evidence_refs.proofloop_verification_ids,
      active: pl.status === 'EXECUTED',
    },
    {
      id: `${run.run_id}:evidence`,
      order: 9,
      kind: 'EVIDENCE_GENERATION',
      label: 'Evidence Generation',
      module: 'ORACLE_ZERO',
      activationStatus: oz.status,
      outcome: oz.status === 'EXECUTED' ? oz.outcome : oz.status,
      detail: oz.detail,
      timestamp: stageByModule('ORACLE_ZERO') ?? (oz.status === 'EXECUTED' ? run.completed_at : null),
      recordIds: [...run.evidence_refs.oracle_evidence_ids, ...run.evidence_refs.audit_record_ids],
      active: oz.status === 'EXECUTED',
    },
  ];

  // Chronologically ordered replay steps derived strictly from stored run.stages
  const sortedStages = [...run.stages].sort((a, b) => {
    const dt = Date.parse(a.timestamp) - Date.parse(b.timestamp);
    return dt !== 0 ? dt : a.stage_index - b.stage_index;
  });

  const replaySteps: AttackReplayStepModel[] = sortedStages.map((st, idx) => ({
    stepIndex: idx,
    timestamp: st.timestamp,
    label: st.label,
    module: st.module,
    status: st.status,
    decision: st.decision,
    detail: st.detail,
    requestId: st.request_id,
    evidenceId: st.evidence_id,
    isAttackMarker: st.module === 'SECURITY_GATEWAY' || st.module === 'DELEGATE_ZERO' || st.status === 'BLOCKED',
    isContainmentMarker: st.status === 'CONTAINED',
    isVerificationMarker: st.module === 'PROOFLOOP' || st.status === 'VERIFIED',
    isEvidenceMarker: st.module === 'ORACLE_ZERO' || Boolean(st.evidence_id),
  }));

  return {
    runId: run.run_id,
    scenarioId: run.scenario_id,
    scenarioTitle: run.scenario_title,
    severity: run.severity,
    provenance: 'SYNTHETIC_DEMO_EVIDENCE',
    startedAt: run.started_at,
    completedAt: run.completed_at,
    durationMs: run.duration_ms,
    nodes,
    replaySteps,
    moduleActivations: run.module_activations,
  };
}

/**
 * Builds deterministic Risk Heatmap rows strictly from backend scores (Stage 4A/4B/4C & PHANTOMNET).
 * Never invents or recalculates a conflicting frontend risk score.
 */
export function buildRiskHeatmapRows(params: {
  behavioralOverview: BehavioralOverviewOut | null;
  intelligenceOverview: IntelligenceOverviewOut | null;
  incidents: ThreatIncidentOut[];
  attackRuns: AttackSimulationRunOut[];
  resources: EnterpriseResource[];
}): RiskHeatmapRow[] {
  const { behavioralOverview, intelligenceOverview, incidents, attackRuns, resources } = params;
  const rows: RiskHeatmapRow[] = [];

  // 1. Agents (Stage 4C deterministic behavioral risk score, or Stage 4A contextual risk score)
  const assessedAgentIds = new Set<string>();
  if (behavioralOverview) {
    for (const a of behavioralOverview.agent_assessments) {
      assessedAgentIds.add(a.agent_id);
      const isSynth =
        a.is_synthetic_actor || a.baseline.baseline_type === 'SYNTHETIC_DEMO_BASELINE';
      rows.push({
        id: `hm:agent:${a.agent_id}`,
        entityType: 'AGENT',
        entityId: a.agent_id,
        label: `${a.agent_name} (${a.agent_id})`,
        agentId: a.agent_id,
        category: a.risk.detection_status,
        riskScore: a.risk.risk_score,
        scoreSource: 'Stage 4C Behavioral Risk Engine',
        severity: a.risk.severity,
        confidence: a.risk.confidence,
        evidenceCoverage: a.risk.evidence_coverage,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        timestamp: a.assessed_at,
        detail: `${a.baseline.baseline_type} · ${a.anomaly_count} anomaly(ies) · ${a.risk.non_malicious_caveat}`,
        evidenceRefs: a.anomalies.map((an) => an.anomaly_id),
        targetModule: 'agents',
      });
    }
  }
  if (intelligenceOverview) {
    for (const prof of intelligenceOverview.agent_risk_profiles) {
      if (assessedAgentIds.has(prof.subject_id)) continue;
      const isSynth = prof.subject_id.startsWith('SIM-AGT-');
      rows.push({
        id: `hm:agent4a:${prof.subject_id}`,
        entityType: 'AGENT',
        entityId: prof.subject_id,
        label: `${prof.subject_name} (${prof.subject_id})`,
        agentId: prof.subject_id,
        category: 'UNIFIED_CONTEXTUAL_RISK',
        riskScore: prof.score,
        scoreSource: 'Stage 4A Unified Intelligence Engine',
        severity: prof.level,
        confidence: prof.confidence,
        evidenceCoverage: prof.modules_observed.length >= 3 ? 'MODERATE' : 'LIMITED',
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        timestamp: prof.calculated_at,
        detail: prof.confidence_basis,
        evidenceRefs: [],
        targetModule: 'agents',
      });
    }
  }

  // 2. Resources where actual risk data exists (from intelligence events or simulation targets)
  const resourceIncMap = new Map<string, ThreatIncidentOut[]>();
  const evList = intelligenceOverview?.recent_events ?? [];
  for (const inc of incidents) {
    const matchedCodes = new Set<string>();
    for (const ev of evList) {
      if (
        ev.resource_code &&
        (ev.evidence_refs.incident_id === inc.incident_id ||
          inc.related_event_ids.includes(ev.source_record_id))
      ) {
        matchedCodes.add(ev.resource_code);
      }
    }
    for (const rc of matchedCodes) {
      const list = resourceIncMap.get(rc) ?? [];
      list.push(inc);
      resourceIncMap.set(rc, list);
    }
  }
  for (const run of attackRuns) {
    const rc = run.target.resource_code;
    if (!rc || resourceIncMap.has(rc)) continue;
    const matchingIncs = incidents.filter((inc) =>
      run.evidence_refs.incident_ids.includes(inc.incident_id)
    );
    if (matchingIncs.length > 0) {
      resourceIncMap.set(rc, matchingIncs);
    }
  }
  for (const [rc, incs] of resourceIncMap.entries()) {
    const peakInc = [...incs].sort((a, b) => b.threat_score - a.threat_score)[0];
    const resObj = resources.find((r) => r.id === rc);
    const isSynth = incs.every((i) => Boolean(i.is_demo_data));
    rows.push({
      id: `hm:res:${rc}`,
      entityType: 'RESOURCE',
      entityId: rc,
      label: resObj ? `${resObj.name} (${rc})` : rc,
      agentId: peakInc.agent_id,
      category: resObj?.isDecoy ? 'DECOY_HONEYPOT' : (resObj?.classification ?? 'RESOURCE').toUpperCase(),
      riskScore: peakInc.threat_score,
      scoreSource: 'PHANTOMNET Incident Threat Score',
      severity: peakInc.severity,
      confidence: null,
      evidenceCoverage: `${incs.length} incident(s)`,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      timestamp: peakInc.updated_at || peakInc.created_at,
      detail: `Targeted by ${incs.length} incident(s). Peak incident: ${peakInc.incident_id} (${peakInc.status}).`,
      evidenceRefs: incs.map((i) => i.incident_id),
      targetModule: 'datashadow',
    });
  }

  // 3. Active PHANTOMNET Incidents
  for (const inc of incidents) {
    if (inc.status === 'RESOLVED' || inc.status === 'FALSE_POSITIVE') continue;
    const isSynth = Boolean(inc.is_demo_data);
    rows.push({
      id: `hm:inc:${inc.incident_id}`,
      entityType: 'INCIDENT',
      entityId: inc.incident_id,
      label: `${inc.incident_id} · ${inc.title}`,
      agentId: inc.agent_id,
      category: inc.incident_type,
      riskScore: inc.threat_score,
      scoreSource: 'PHANTOMNET Deterministic Scoring',
      severity: inc.severity,
      confidence: null,
      evidenceCoverage: `${inc.related_event_ids.length} threat event(s)`,
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      timestamp: inc.updated_at || inc.created_at,
      detail: inc.description || inc.title,
      evidenceRefs: [inc.incident_id, ...inc.related_event_ids.slice(0, 4)],
      targetModule: 'phantomnet',
    });
  }

  // 4. Stage 4C Behavioral Anomalies (uses parent agent's deterministic behavioral risk score)
  if (behavioralOverview) {
    const assessmentByAgent = new Map<string, BehavioralAgentAssessmentOut>(
      behavioralOverview.agent_assessments.map((a) => [a.agent_id, a])
    );
    for (const anm of behavioralOverview.recent_anomalies) {
      const parent = assessmentByAgent.get(anm.agent_id);
      rows.push({
        id: `hm:anm:${anm.anomaly_id}`,
        entityType: 'BEHAVIORAL_ANOMALY',
        entityId: anm.anomaly_id,
        label: `${anm.agent_name} · ${anm.category.replace(/_/g, ' ')}`,
        agentId: anm.agent_id,
        category: anm.category,
        riskScore: parent ? parent.risk.risk_score : 0,
        scoreSource: 'Stage 4C Agent Behavioral Score',
        severity: anm.severity,
        confidence: anm.confidence,
        evidenceCoverage: `${anm.evidence_references.length} ref(s)`,
        provenance: anm.is_synthetic_demo
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'LIVE_BACKEND_EVIDENCE',
        timestamp: anm.detected_at,
        detail: anm.observed_behavior,
        evidenceRefs: anm.evidence_references.map((r) => r.record_id),
        targetModule: 'analytics',
      });
    }
  }

  // 5. Stage 4B Attack Simulations (deterministic Stage 4A contextual score from run)
  for (const run of attackRuns) {
    rows.push({
      id: `hm:sim:${run.run_id}`,
      entityType: 'ATTACK_SIMULATION',
      entityId: run.run_id,
      label: `${run.scenario_title} (${run.run_id})`,
      agentId: run.attacker.agent_id,
      category: run.category,
      riskScore: run.risk_assessment.contextual_risk_score,
      scoreSource: 'Stage 4A/4B Simulation Risk Assessment',
      severity: run.risk_assessment.contextual_risk_level,
      confidence: null,
      evidenceCoverage: `${run.evidence_refs.oracle_evidence_ids.length} Oracle / ${run.evidence_refs.proofloop_verification_ids.length} ProofLoop`,
      provenance: 'SYNTHETIC_DEMO_EVIDENCE',
      timestamp: run.completed_at,
      detail: run.risk_assessment.suspicion_summary || run.authorization_outcome.reason,
      evidenceRefs: [
        ...run.evidence_refs.incident_ids,
        ...run.evidence_refs.proofloop_verification_ids,
        ...run.evidence_refs.oracle_evidence_ids,
      ],
      targetModule: 'simulation',
    });
  }

  return rows.sort((a, b) => b.riskScore - a.riskScore);
}

/**
 * Builds the cross-module Stage 4D Evidence Correlation Graph across all 8 required entity types:
 * Agent, Security Event, PHANTOMNET Incident, PROOFLOOP Verification, ORACLE ZERO Evidence,
 * Audit Record, Unified Intelligence Analysis, and Behavioral Anomaly.
 * Never invents relationships or claims integrity without actual verification data.
 */
export function buildEvidenceCorrelationGraph(params: {
  agents: AutonomousAgent[];
  unifiedEvents: UnifiedSecurityEventOut[];
  incidents: ThreatIncidentOut[];
  proofLoopRecords?: ProofLoopVerificationRecordOut[];
  oracleEvidence?: OracleEvidenceRecordOut[];
  auditRecords?: AuditRecordOut[];
  intelligenceOverview: IntelligenceOverviewOut | null;
  behavioralAnomalies: BehavioralAnomalyOut[];
  focusAgentId?: string | null;
}): EvidenceCorrelationGraphModel {
  const {
    agents,
    unifiedEvents,
    incidents,
    proofLoopRecords = [],
    oracleEvidence = [],
    auditRecords = [],
    intelligenceOverview,
    behavioralAnomalies,
    focusAgentId = null,
  } = params;

  const nodes: CorrelationGraphNode[] = [];
  const edges: CorrelationGraphEdge[] = [];
  const missingReferences: MissingEvidenceReference[] = [];
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();

  const addNode = (node: CorrelationGraphNode) => {
    if (nodeIds.has(node.id)) return;
    nodeIds.add(node.id);
    nodes.push(node);
  };
  const addEdge = (source: string, target: string, relation: string) => {
    if (!nodeIds.has(source) || !nodeIds.has(target)) return;
    const id = `${source}->${target}:${relation}`;
    if (edgeIds.has(id)) return;
    edgeIds.add(id);
    edges.push({ id, source, target, relation });
  };

  const plById = new Map(proofLoopRecords.map((p) => [p.verification_id, p]));
  const orById = new Map(oracleEvidence.map((e) => [e.evidence_id, e]));
  const audById = new Map(auditRecords.map((a) => [a.id, a]));
  const incById = new Map(incidents.map((i) => [i.incident_id, i]));

  // 1. Agents
  const filteredAgents = focusAgentId
    ? agents.filter((a) => a.id === focusAgentId)
    : agents.slice(0, 8);
  for (const ag of filteredAgents) {
    const isSynth = ag.id.startsWith('SIM-AGT-');
    addNode({
      id: `agent:${ag.id}`,
      nodeType: 'AGENT',
      recordId: ag.id,
      label: ag.name,
      subtitle: `${ag.id} · ${ag.role}`,
      severity:
        ag.status === 'quarantined'
          ? 'CRITICAL'
          : ag.status === 'suspicious'
          ? 'HIGH'
          : 'INFO',
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim: 'NOT_VERIFIED',
      timestamp: null,
      targetModule: 'agents',
      metadata: {
        status: ag.status,
        trustScore: ag.trustScore,
        delegationDepth: ag.delegationDepth,
      },
    });
  }

  // 2. Security Events (Stage 4A unified events)
  const relevantEvents = (
    focusAgentId ? unifiedEvents.filter((e) => e.agent_id === focusAgentId) : unifiedEvents
  ).slice(0, 12);

  for (const ev of relevantEvents) {
    const evNodeId = `event:${ev.event_id}`;
    addNode({
      id: evNodeId,
      nodeType: 'SECURITY_EVENT',
      recordId: ev.event_id,
      label: `${ev.source_module} · ${ev.deterministic_decision}`,
      subtitle: ev.summary.slice(0, 68),
      severity: ev.severity,
      provenance: ev.is_synthetic_demo ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim: 'NOT_VERIFIED',
      timestamp: ev.timestamp,
      targetModule: 'phantomnet',
      metadata: {
        module: ev.source_module,
        requestId: ev.request_id,
        resource: ev.resource_code,
      },
    });
    if (ev.agent_id && nodeIds.has(`agent:${ev.agent_id}`)) {
      addEdge(`agent:${ev.agent_id}`, evNodeId, 'EMITTED_EVENT');
    }
  }

  // 3. PHANTOMNET Incidents
  const relevantIncidents = (
    focusAgentId ? incidents.filter((i) => i.agent_id === focusAgentId) : incidents
  ).slice(0, 8);
  for (const inc of relevantIncidents) {
    const incNodeId = `incident:${inc.incident_id}`;
    addNode({
      id: incNodeId,
      nodeType: 'PHANTOMNET_INCIDENT',
      recordId: inc.incident_id,
      label: inc.incident_id,
      subtitle: `${inc.status} · ${inc.title}`,
      severity: inc.severity,
      provenance: inc.is_demo_data ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim: 'NOT_VERIFIED',
      timestamp: inc.updated_at || inc.created_at,
      targetModule: 'phantomnet',
      metadata: {
        status: inc.status,
        riskScore: inc.threat_score,
        eventsCount: inc.related_event_ids.length,
      },
    });
    if (nodeIds.has(`agent:${inc.agent_id}`)) {
      addEdge(`agent:${inc.agent_id}`, incNodeId, 'TRIGGERED_INCIDENT');
    }
  }

  // 4. PROOFLOOP Verifications (real records only)
  const relevantPl = (
    focusAgentId
      ? proofLoopRecords.filter((p) => p.agent_id === focusAgentId)
      : proofLoopRecords
  ).slice(0, 10);
  for (const pl of relevantPl) {
    const plNodeId = `proofloop:${pl.verification_id}`;
    addNode({
      id: plNodeId,
      nodeType: 'PROOFLOOP_VERIFICATION',
      recordId: pl.verification_id,
      label: pl.verification_id,
      subtitle: `${pl.verification_status} · ${pl.resource_id}`,
      severity:
        pl.verification_status === 'INTEGRITY_ERROR' || pl.verification_status === 'VERIFICATION_FAILED'
          ? 'CRITICAL'
          : 'INFO',
      provenance: pl.is_demo_data ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim:
        pl.verification_status === 'VERIFIED'
          ? 'VERIFIED'
          : pl.verification_status === 'VERIFICATION_FAILED' || pl.verification_status === 'INTEGRITY_ERROR'
          ? 'FAILED'
          : 'NOT_VERIFIED',
      timestamp: pl.verification_timestamp,
      targetModule: 'proofloop',
      metadata: {
        status: pl.verification_status,
        requestId: pl.request_id,
        digest: pl.evidence_digest.slice(0, 16),
      },
    });
    if (pl.agent_id && nodeIds.has(`agent:${pl.agent_id}`)) {
      addEdge(`agent:${pl.agent_id}`, plNodeId, 'VERIFIED_BY');
    }
  }

  // 5. ORACLE ZERO Evidence Records (real records only)
  const relevantOracle = (
    focusAgentId
      ? oracleEvidence.filter((e) => e.agent_id === focusAgentId)
      : oracleEvidence
  ).slice(0, 10);
  for (const ev of relevantOracle) {
    const orNodeId = `oracle:${ev.evidence_id}`;
    addNode({
      id: orNodeId,
      nodeType: 'ORACLE_EVIDENCE',
      recordId: ev.evidence_id,
      label: ev.evidence_id,
      subtitle: `${ev.source_module} · ${ev.integrity_status}`,
      severity: ev.severity,
      provenance: ev.is_synthetic_demo ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim:
        ev.integrity_status === 'INTACT'
          ? 'VERIFIED'
          : ev.integrity_status === 'TAMPERED' || ev.integrity_status === 'BROKEN_CHAIN'
          ? 'FAILED'
          : 'NOT_VERIFIED',
      timestamp: ev.event_timestamp,
      targetModule: 'evidence',
      metadata: {
        integrityStatus: ev.integrity_status,
        provenanceCategory: ev.provenance_category,
        sourceRecordId: ev.source_record_id,
      },
    });
    if (ev.agent_id && nodeIds.has(`agent:${ev.agent_id}`)) {
      addEdge(`agent:${ev.agent_id}`, orNodeId, 'INDEXED_EVIDENCE');
    }
    if (ev.incident_id && nodeIds.has(`incident:${ev.incident_id}`)) {
      addEdge(`incident:${ev.incident_id}`, orNodeId, 'EVIDENCED_BY');
    }
    if (ev.proofloop_verification_id && nodeIds.has(`proofloop:${ev.proofloop_verification_id}`)) {
      addEdge(`proofloop:${ev.proofloop_verification_id}`, orNodeId, 'SEALED_IN_ORACLE');
    }
  }

  // 6. Audit Records
  const relevantAudit = (
    focusAgentId ? auditRecords.filter((a) => a.agent_id === focusAgentId) : auditRecords
  ).slice(0, 10);
  for (const aud of relevantAudit) {
    const audNodeId = `audit:${aud.id}`;
    const isSynth = Boolean(
      aud.request_id === 'REQ-INIT-001' || (aud.agent_id && aud.agent_id.startsWith('SIM-AGT-'))
    );
    addNode({
      id: audNodeId,
      nodeType: 'AUDIT_RECORD',
      recordId: aud.id,
      label: aud.id,
      subtitle: `${aud.decision} · ${aud.event_type}`,
      severity: aud.severity === 'CRITICAL' ? 'CRITICAL' : aud.severity === 'WARNING' ? 'HIGH' : 'INFO',
      provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim: 'NOT_VERIFIED',
      timestamp: aud.created_at,
      targetModule: 'evidence',
      metadata: {
        sha256: aud.sha256_hash.slice(0, 16),
        requestId: aud.request_id,
      },
    });
    if (aud.agent_id && nodeIds.has(`agent:${aud.agent_id}`)) {
      addEdge(`agent:${aud.agent_id}`, audNodeId, 'LOGGED_AUDIT');
    }
  }

  // 7. Stage 4A Unified Intelligence Correlated Clusters
  if (intelligenceOverview?.correlated_clusters) {
    const relevantClusters = (
      focusAgentId
        ? intelligenceOverview.correlated_clusters.filter((c) => c.agent_id === focusAgentId)
        : intelligenceOverview.correlated_clusters
    ).slice(0, 6);
    for (const cl of relevantClusters) {
      const uiNodeId = `intel:${cl.cluster_id}`;
      addNode({
        id: uiNodeId,
        nodeType: 'UNIFIED_INTELLIGENCE',
        recordId: cl.cluster_id,
        label: cl.cluster_id,
        subtitle: `Risk ${cl.contextual_risk.score}/100 · ${cl.modules_involved.length} modules`,
        severity: cl.highest_severity,
        provenance: cl.is_synthetic_demo ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        integrityClaim: intelligenceOverview.summary.cross_module_integrity_valid
          ? 'VERIFIED'
          : 'NOT_VERIFIED',
        timestamp: cl.last_event_at,
        targetModule: 'analytics',
        metadata: {
          riskScore: cl.contextual_risk.score,
          eventCount: cl.event_count,
          chainComplete: cl.cross_module_chain_complete,
        },
      });
      if (cl.agent_id && nodeIds.has(`agent:${cl.agent_id}`)) {
        addEdge(`agent:${cl.agent_id}`, uiNodeId, 'CORRELATED_CLUSTER');
      }
      for (const incId of cl.evidence_refs.incident_ids) {
        if (nodeIds.has(`incident:${incId}`)) {
          addEdge(uiNodeId, `incident:${incId}`, 'LINKS_INCIDENT');
        } else if (!incById.has(incId)) {
          missingReferences.push({
            fromNodeId: uiNodeId,
            fromRecordId: cl.cluster_id,
            expectedType: 'PHANTOMNET_INCIDENT',
            expectedRecordId: incId,
            reason: 'Referenced PHANTOMNET incident is not loaded in current runtime snapshot.',
          });
        }
      }
    }
  }

  // 8. Stage 4C Behavioral Anomalies + explicit missing-reference checks
  const relevantAnoms = (
    focusAgentId
      ? behavioralAnomalies.filter((a) => a.agent_id === focusAgentId)
      : behavioralAnomalies
  ).slice(0, 10);

  for (const anm of relevantAnoms) {
    const anmNodeId = `anomaly:${anm.anomaly_id}`;
    addNode({
      id: anmNodeId,
      nodeType: 'BEHAVIORAL_ANOMALY',
      recordId: anm.anomaly_id,
      label: anm.anomaly_id,
      subtitle: `${anm.category.replace(/_/g, ' ')} · ${anm.severity}`,
      severity: anm.severity,
      provenance: anm.is_synthetic_demo ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
      integrityClaim: 'NOT_VERIFIED',
      timestamp: anm.detected_at,
      targetModule: 'analytics',
      metadata: {
        confidence: anm.confidence,
        provenance: anm.provenance,
        evidenceCount: anm.evidence_references.length,
      },
    });
    if (nodeIds.has(`agent:${anm.agent_id}`)) {
      addEdge(`agent:${anm.agent_id}`, anmNodeId, 'BEHAVIORAL_ANOMALY');
    }

    for (const ref of anm.evidence_references) {
      if (ref.ref_type === 'INCIDENT') {
        if (nodeIds.has(`incident:${ref.record_id}`)) {
          addEdge(anmNodeId, `incident:${ref.record_id}`, 'GROUNDED_IN_INCIDENT');
        } else if (!incById.has(ref.record_id)) {
          missingReferences.push({
            fromNodeId: anmNodeId,
            fromRecordId: anm.anomaly_id,
            expectedType: 'PHANTOMNET_INCIDENT',
            expectedRecordId: ref.record_id,
            reason: 'Incident reference unavailable in current client dataset.',
          });
        }
      } else if (ref.ref_type === 'PROOFLOOP_VERIFICATION') {
        if (nodeIds.has(`proofloop:${ref.record_id}`)) {
          addEdge(anmNodeId, `proofloop:${ref.record_id}`, 'GROUNDED_IN_PROOFLOOP');
        } else if (!plById.has(ref.record_id)) {
          missingReferences.push({
            fromNodeId: anmNodeId,
            fromRecordId: anm.anomaly_id,
            expectedType: 'PROOFLOOP_VERIFICATION',
            expectedRecordId: ref.record_id,
            reason: 'PROOFLOOP verification record not fetched or outside current window.',
          });
        }
      } else if (ref.ref_type === 'ORACLE_EVIDENCE') {
        if (nodeIds.has(`oracle:${ref.record_id}`)) {
          addEdge(anmNodeId, `oracle:${ref.record_id}`, 'GROUNDED_IN_ORACLE');
        } else if (!orById.has(ref.record_id)) {
          missingReferences.push({
            fromNodeId: anmNodeId,
            fromRecordId: anm.anomaly_id,
            expectedType: 'ORACLE_EVIDENCE',
            expectedRecordId: ref.record_id,
            reason: 'ORACLE ZERO evidence record not loaded in current page.',
          });
        }
      } else if (ref.ref_type === 'AUDIT_RECORD') {
        if (nodeIds.has(`audit:${ref.record_id}`)) {
          addEdge(anmNodeId, `audit:${ref.record_id}`, 'GROUNDED_IN_AUDIT');
        } else if (!audById.has(ref.record_id)) {
          missingReferences.push({
            fromNodeId: anmNodeId,
            fromRecordId: anm.anomaly_id,
            expectedType: 'AUDIT_RECORD',
            expectedRecordId: ref.record_id,
            reason: 'Audit record outside current 60-record window.',
          });
        }
      }
    }
  }

  // Link unified events to their referenced audit / proofloop / oracle / incident records (and record missing refs honestly)
  for (const ev of relevantEvents) {
    const evNodeId = `event:${ev.event_id}`;
    if (ev.evidence_refs.incident_id) {
      if (nodeIds.has(`incident:${ev.evidence_refs.incident_id}`)) {
        addEdge(evNodeId, `incident:${ev.evidence_refs.incident_id}`, 'CORRELATED_INCIDENT');
      } else if (!incById.has(ev.evidence_refs.incident_id)) {
        missingReferences.push({
          fromNodeId: evNodeId,
          fromRecordId: ev.event_id,
          expectedType: 'PHANTOMNET_INCIDENT',
          expectedRecordId: ev.evidence_refs.incident_id,
          reason: 'Referenced PHANTOMNET incident not present in loaded dataset.',
        });
      }
    }
    if (ev.evidence_refs.proofloop_verification_id) {
      if (nodeIds.has(`proofloop:${ev.evidence_refs.proofloop_verification_id}`)) {
        addEdge(evNodeId, `proofloop:${ev.evidence_refs.proofloop_verification_id}`, 'VERIFIED_BY');
      } else if (!plById.has(ev.evidence_refs.proofloop_verification_id)) {
        missingReferences.push({
          fromNodeId: evNodeId,
          fromRecordId: ev.event_id,
          expectedType: 'PROOFLOOP_VERIFICATION',
          expectedRecordId: ev.evidence_refs.proofloop_verification_id,
          reason: 'Referenced PROOFLOOP record not present in loaded dataset.',
        });
      }
    }
    if (ev.evidence_refs.oracle_evidence_id) {
      if (nodeIds.has(`oracle:${ev.evidence_refs.oracle_evidence_id}`)) {
        addEdge(evNodeId, `oracle:${ev.evidence_refs.oracle_evidence_id}`, 'INDEXED_IN_ORACLE');
      } else if (!orById.has(ev.evidence_refs.oracle_evidence_id)) {
        missingReferences.push({
          fromNodeId: evNodeId,
          fromRecordId: ev.event_id,
          expectedType: 'ORACLE_EVIDENCE',
          expectedRecordId: ev.evidence_refs.oracle_evidence_id,
          reason: 'Referenced ORACLE ZERO evidence record not present in loaded dataset.',
        });
      }
    }
    if (ev.evidence_refs.audit_record_id) {
      if (nodeIds.has(`audit:${ev.evidence_refs.audit_record_id}`)) {
        addEdge(evNodeId, `audit:${ev.evidence_refs.audit_record_id}`, 'RECORDED_IN_AUDIT');
      } else if (!audById.has(ev.evidence_refs.audit_record_id)) {
        missingReferences.push({
          fromNodeId: evNodeId,
          fromRecordId: ev.event_id,
          expectedType: 'AUDIT_RECORD',
          expectedRecordId: ev.evidence_refs.audit_record_id,
          reason: 'Referenced audit record not present in loaded dataset.',
        });
      }
    }
  }

  return {
    nodes,
    edges,
    missingReferences,
    verifiedIntegrityAvailable: Boolean(
      proofLoopRecords.length > 0 ||
        oracleEvidence.length > 0 ||
        intelligenceOverview?.summary.cross_module_integrity_valid
    ),
    generatedAt: new Date().toISOString(),
  };
}
