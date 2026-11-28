import {
  AgentActivityItem,
  AgentOut,
  AuditRecordOut,
  DataEventOut,
  DecoyResourceOut,
  GatewayEvaluateResponse,
  PolicyOut,
  ResourceOut,
  ThreatIncidentOut,
} from '../types/api';
import {
  AgentActivity,
  AutonomousAgent,
  DataFlowPath,
  DataTier,
  EnterpriseResource,
  EvidenceRecord,
  ProofLoopTrace,
  SecurityPolicy,
  ThreatConstellationNode,
  TrustStatus,
} from '../types/nexus';

const SEEDED_AGENT_POSITIONS: Record<string, [number, number, number]> = {
  'AGT-RES-001': [5.9, -1.6, -3.5],
  'AGT-FIN-001': [5.4, 1.8, 3.6],
  'AGT-HR-001': [-5.6, -1.9, -4.2],
  'AGT-SUP-001': [0.4, 4.4, -4.8],
  'AGT-OPS-001': [-5.8, 2.1, 3.2],
};

const SEEDED_RESOURCE_POSITIONS: Record<string, [number, number, number]> = {
  PUBLIC_REPORTS: [0.2, 2.1, -3.1],
  INTERNAL_DOCUMENTS: [3.2, -0.8, -2.4],
  FINANCIAL_DB: [3.3, 1.2, 1.5],
  EMPLOYEE_DB: [-3.1, -1.6, 1.4],
  CUSTOMER_TICKETS: [-3.4, 0.9, -2.1],
  OPERATIONS_QUEUE: [0.0, 2.9, 2.2],
};

function hashSeed(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function deterministicOrbitPosition(
  key: string,
  radiusMin: number,
  radiusSpan: number,
  ySpread: number
): [number, number, number] {
  const h = hashSeed(key);
  const angle = ((h % 360) * Math.PI) / 180;
  const r = radiusMin + ((h >> 8) % 100) / 100 * radiusSpan;
  const y = ((((h >> 16) % 200) / 100) - 1) * ySpread;
  return [
    Number((Math.cos(angle) * r).toFixed(2)),
    Number(y.toFixed(2)),
    Number((Math.sin(angle) * r).toFixed(2)),
  ];
}

function mapAgentStatus(agent: AgentOut): TrustStatus {
  const s = agent.status.toUpperCase();
  if (s === 'SUSPENDED' || s === 'DEACTIVATED' || s === 'INACTIVE') return 'quarantined';
  if (agent.trust_score < 55) return 'suspicious';
  if (agent.trust_score < 85) return 'elevated';
  return 'trusted';
}

function mapRiskLevel(agent: AgentOut): AutonomousAgent['riskLevel'] {
  const s = agent.status.toUpperCase();
  if (s === 'SUSPENDED' || s === 'DEACTIVATED') return 'critical';
  if (s === 'INACTIVE' || agent.trust_score < 60) return 'high';
  if (agent.trust_score < 85) return 'moderate';
  return 'low';
}

export function formatUtcTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return iso;
  }
}

export function mapActivityItem(item: AgentActivityItem, idx: number): AgentActivity {
  return {
    id: item.request_id || `act-${idx}`,
    timestamp: formatUtcTime(item.created_at).slice(11, 19),
    action: `${item.action} · ${item.purpose}`,
    resourceId: item.resource,
    resourceName: item.resource,
    verdict: item.decision === 'ALLOW' ? 'authorized' : 'blocked',
    latencyMs: 6,
    reason: item.reason,
  };
}

export function mapBackendResource(res: ResourceOut): EnterpriseResource {
  const cls = res.classification.toLowerCase() as DataTier;
  const kind = (
    ['warehouse', 'database', 'vault', 'api', 'lake', 'decoy'].includes(res.kind)
      ? res.kind
      : 'database'
  ) as EnterpriseResource['kind'];

  return {
    id: res.code,
    name: res.name,
    kind,
    classification: cls === 'public' || cls === 'internal' || cls === 'confidential' ? cls : 'internal',
    isDecoy: res.is_decoy,
    position:
      SEEDED_RESOURCE_POSITIONS[res.code] ??
      deterministicOrbitPosition(res.code, 2.5, 1.4, 2.2),
    recordsCount: res.records_count,
    encryption: res.encryption,
    ownerTeam: res.owner_team,
    activeConnections: 1,
  };
}

export function mapBackendAgent(
  agent: AgentOut,
  resources: EnterpriseResource[],
  activities: AgentActivity[] = []
): AutonomousAgent {
  const activePerms = agent.permissions.filter((p) => p.status === 'ACTIVE');
  const connected = Array.from(
    new Set(
      activePerms
        .map((p) => p.resource_target)
        .filter((code) => resources.some((r) => r.id === code))
    )
  );

  const fingerprintHex = agent.did.replace('did:tf:ed25519:', '').padEnd(16, '0');
  const groupedFingerprint = `SHA256:${fingerprintHex.slice(0, 4)}:${fingerprintHex.slice(
    4,
    8
  )}:${fingerprintHex.slice(8, 12)}:${fingerprintHex.slice(12, 16)}`;

  return {
    id: agent.id,
    name: agent.name,
    role: `${agent.role} · ${agent.agent_type}`,
    model: agent.model_name,
    did: agent.did,
    publicKeyFingerprint: groupedFingerprint,
    delegator: agent.delegator,
    delegationDepth: agent.delegation_depth,
    trustScore: agent.trust_score,
    status: mapAgentStatus(agent),
    riskLevel: mapRiskLevel(agent),
    position:
      SEEDED_AGENT_POSITIONS[agent.id] ??
      deterministicOrbitPosition(agent.id, 5.2, 1.8, 2.8),
    permissions:
      activePerms.length > 0
        ? activePerms.map((p) => `${p.permission_code} [${p.action} -> ${p.resource_target}]`)
        : ['none (no active permissions)'],
    connectedResources: connected,
    actionsPerMin: Math.max(4, activePerms.length * 24),
    dataVolumeMb: Number((activePerms.length * 14.5).toFixed(1)),
    anomalyDrift: agent.anomaly_drift,
    lastVerified: agent.last_activity_at
      ? formatUtcTime(agent.last_activity_at)
      : formatUtcTime(agent.updated_at),
    activities,
  };
}

export function mapDataEventToFlow(ev: DataEventOut): DataFlowPath {
  const tier = ev.classification.toLowerCase();
  const safeTier: DataTier =
    tier === 'public' || tier === 'internal' || tier === 'confidential' ? tier : 'internal';
  return {
    id: ev.id,
    sourceId: ev.source_resource,
    sourceName: ev.source_resource,
    agentId: ev.agent_id ?? 'UNKNOWN',
    agentName: ev.agent_name,
    destinationName: ev.destination || 'Agent Runtime Context',
    tier: safeTier,
    throughputMbps: ev.decision === 'ALLOW' ? 12.4 : 0.0,
    status: ev.interrupted ? 'interrupted' : safeTier === 'confidential' ? 'inspected' : 'flowing',
    interruptionReason: ev.interrupted
      ? ev.risk_signal || `Blocked by ${ev.policy_result}`
      : undefined,
    dataSample: `action=${ev.action} · policy=${ev.policy_result}${
      ev.risk_signal ? ` · signal=${ev.risk_signal}` : ''
    }`,
    timestamp: formatUtcTime(ev.created_at).slice(11, 19),
  };
}

export function mapBackendPolicy(pol: PolicyOut): SecurityPolicy {
  const cls = pol.resource_classification.toLowerCase();
  const safeCls: SecurityPolicy['resourceClassification'] =
    cls === 'public' || cls === 'internal' || cls === 'confidential' ? cls : 'any';
  const eff = pol.effect.toLowerCase();
  const safeEff: SecurityPolicy['effect'] =
    eff === 'allow' || eff === 'quarantine' ? eff : 'deny';

  return {
    id: pol.id,
    name: pol.name,
    description: pol.description,
    enabled: pol.enabled,
    priority: pol.priority,
    subjectScope: `Role: ${pol.subject_role}`,
    actionScope: `${pol.action_scope} (${pol.resource_code})`,
    resourceClassification: safeCls,
    condition: pol.condition_expression,
    effect: safeEff,
    hitCount24h: pol.hit_count_24h,
  };
}

export function mapAuditRecordToEvidence(rec: AuditRecordOut): EvidenceRecord {
  const sev = rec.severity.toLowerCase();
  return {
    id: rec.id,
    timestamp: formatUtcTime(rec.created_at),
    eventType: rec.event_type,
    agentId: rec.agent_id,
    agentName: rec.agent_name,
    resourceName: rec.resource_name,
    verdict: rec.decision === 'ALLOW' ? 'authorized' : 'blocked',
    severity: sev === 'critical' ? 'critical' : sev === 'warning' ? 'warning' : 'info',
    sha256: rec.sha256_hash,
    prevHash: rec.prev_hash,
    merkleRoot: `0x${rec.sha256_hash.slice(0, 16)}`,
    policyId: rec.policy_id,
    summary: rec.summary,
    forensicPayload: rec.payload,
  };
}

export function mapGatewayResponseToTrace(
  res: GatewayEvaluateResponse,
  agentName: string
): ProofLoopTrace {
  return {
    id: res.request_id,
    timestamp: formatUtcTime(res.timestamp).slice(11, 19),
    agentName: agentName || res.agent_id,
    agentDid: res.agent_id,
    operation: `${res.action} -> ${res.resource}`,
    resourceName: res.resource,
    verdict: res.decision === 'ALLOW' ? 'authorized' : 'blocked',
    totalDurationMs: res.steps.reduce((acc, s) => acc + s.duration_ms, 0) || 10,
    receiptHash: res.audit_sha256 ? `0x${res.audit_sha256.slice(0, 12)}...` : 'unsealed',
    stages: res.steps.map((s) => ({
      name: s.label,
      check: s.detail,
      durationMs: s.duration_ms,
      passed: s.passed,
      artifact: `phase=${s.phase}`,
    })),
  };
}

export function mapDecoyToEnterpriseResource(
  decoy: DecoyResourceOut
): EnterpriseResource {
  const cls = decoy.classification.toLowerCase() as DataTier;
  return {
    id: decoy.resource_code,
    name: decoy.decoy_name,
    kind: 'decoy',
    classification:
      cls === 'public' || cls === 'internal' || cls === 'confidential'
        ? cls
        : 'confidential',
    isDecoy: true,
    position: deterministicOrbitPosition(decoy.resource_code, 2.7, 1.5, 2.2),
    recordsCount: `${decoy.hit_count} trap hits · Synthetic`,
    encryption: `PhantomNet ${decoy.detection_rule_id} (${decoy.status})`,
    ownerTeam: 'PHANTOMNET Deception Mesh',
    activeConnections: decoy.hit_count,
  };
}

export function mapPhantomIncidentToThreatNode(
  inc: ThreatIncidentOut,
  idx: number,
  allIncidents: ThreatIncidentOut[]
): ThreatConstellationNode {
  const category: ThreatConstellationNode['category'] = inc.incident_type.includes(
    'DECOY'
  )
    ? 'decoy-trip'
    : inc.incident_type.includes('EXPORT')
    ? 'exfiltration'
    : inc.incident_type.includes('BYPASS') || inc.incident_type.includes('DELEGATION')
    ? 'privilege-escalation'
    : 'lateral-probe';

  const severity: ThreatConstellationNode['severity'] =
    inc.severity === 'CRITICAL'
      ? 'critical'
      : inc.severity === 'HIGH'
      ? 'high'
      : 'medium';

  const h = hashSeed(inc.incident_id);
  const x = 18 + (((h + idx * 23) % 64));
  const y = 20 + ((((h >> 5) + idx * 19) % 58));

  const relatedIds = allIncidents
    .filter((other) => other.incident_id !== inc.incident_id && other.agent_id === inc.agent_id)
    .slice(0, 3)
    .map((other) => other.incident_id);

  return {
    id: inc.incident_id,
    title: inc.title,
    severity,
    category,
    agentId: inc.agent_id,
    agentName: inc.agent_name,
    targetResource: inc.incident_type,
    vectorSummary: `${inc.description} (${inc.score_explanation})`,
    indicators: [
      `Score: ${inc.threat_score}/100 (${inc.severity})`,
      `Status: ${inc.status} · Containment: ${inc.containment_status}`,
      `Correlated Events: ${inc.related_event_ids.length}`,
    ],
    contained:
      inc.containment_status === 'CONTAINED' ||
      inc.status === 'RESOLVED' ||
      inc.status === 'FALSE_POSITIVE',
    detectedAt: formatUtcTime(inc.created_at).slice(11, 19),
    x,
    y,
    relatedIds,
  };
}
