export type ModuleId =
  | 'nexus'
  | 'agents'
  | 'identity'
  | 'datashadow'
  | 'phantomnet'
  | 'airisk'
  | 'simulation'
  | 'proofloop'
  | 'evidence'
  | 'policy'
  | 'analytics'
  | 'config';

export type TrustStatus = 'trusted' | 'elevated' | 'suspicious' | 'quarantined';
export type DataTier = 'public' | 'internal' | 'confidential';
export type ActionVerdict = 'authorized' | 'blocked' | 'contained';

export interface AgentActivity {
  id: string;
  timestamp: string;
  action: string;
  resourceId: string;
  resourceName: string;
  verdict: ActionVerdict;
  latencyMs: number;
  reason: string;
}

export interface AutonomousAgent {
  id: string;
  name: string;
  role: string;
  model: string;
  did: string;
  publicKeyFingerprint: string;
  delegator: string;
  delegationDepth: number;
  trustScore: number;
  status: TrustStatus;
  riskLevel: 'low' | 'moderate' | 'high' | 'critical';
  position: [number, number, number];
  permissions: string[];
  connectedResources: string[];
  actionsPerMin: number;
  dataVolumeMb: number;
  anomalyDrift: number;
  lastVerified: string;
  activities: AgentActivity[];
}

export interface EnterpriseResource {
  id: string;
  name: string;
  kind: 'warehouse' | 'database' | 'vault' | 'api' | 'lake' | 'decoy';
  classification: DataTier;
  isDecoy: boolean;
  position: [number, number, number];
  recordsCount: string;
  encryption: string;
  ownerTeam: string;
  activeConnections: number;
}

export interface DataFlowPath {
  id: string;
  sourceId: string;
  sourceName: string;
  agentId: string;
  agentName: string;
  destinationName: string;
  tier: DataTier;
  throughputMbps: number;
  status: 'flowing' | 'inspected' | 'interrupted';
  interruptionReason?: string;
  dataSample: string;
  timestamp: string;
}

export interface ThreatConstellationNode {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium';
  category: 'exfiltration' | 'privilege-escalation' | 'decoy-trip' | 'lateral-probe';
  agentId: string;
  agentName: string;
  targetResource: string;
  vectorSummary: string;
  indicators: string[];
  contained: boolean;
  detectedAt: string;
  x: number;
  y: number;
  relatedIds: string[];
}

export type SimulationScenarioId =
  | 'authorized-request'
  | 'unauthorized-db'
  | 'sensitive-export'
  | 'decoy-interaction'
  | 'scenario-4-hr-approved'
  | 'scenario-5-revoked-agent'
  | 'phantom-scenario-1-decoy'
  | 'phantom-scenario-2-revoked'
  | 'phantom-scenario-3-impersonation'
  | 'phantom-scenario-4-repeated-unauth'
  | 'phantom-scenario-5-exfiltration'
  | 'phantom-scenario-6-gateway-bypass'
  | 'phantom-scenario-7-suspended'
  | 'phantom-scenario-8-investigate';

export interface SimulationStep {
  phase: 'request' | 'identity' | 'policy' | 'decision' | 'evidence';
  label: string;
  detail: string;
  durationMs: number;
  passed: boolean;
}

export interface SimulationScenario {
  id: SimulationScenarioId;
  title: string;
  subtitle: string;
  agentId: string;
  agentName: string;
  resourceId: string;
  resourceName: string;
  actionPayload: string;
  verdict: ActionVerdict;
  reason: string;
  policyTriggered: string;
  evidenceHash: string;
  steps: SimulationStep[];
}

export interface ProofLoopTrace {
  id: string;
  timestamp: string;
  agentName: string;
  agentDid: string;
  operation: string;
  resourceName: string;
  verdict: ActionVerdict;
  totalDurationMs: number;
  receiptHash: string;
  stages: {
    name: string;
    check: string;
    durationMs: number;
    passed: boolean;
    artifact: string;
  }[];
}

export interface EvidenceRecord {
  id: string;
  timestamp: string;
  eventType: string;
  agentId: string;
  agentName: string;
  resourceName: string;
  verdict: ActionVerdict;
  severity: 'info' | 'warning' | 'critical';
  sha256: string;
  prevHash: string;
  merkleRoot: string;
  policyId: string;
  summary: string;
  forensicPayload: Record<string, unknown>;
}

export interface SecurityPolicy {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  subjectScope: string;
  actionScope: string;
  resourceClassification: DataTier | 'decoy' | 'any';
  condition: string;
  effect: 'allow' | 'deny' | 'quarantine';
  hitCount24h: number;
}

export interface NexusLayerState {
  trustBoundaries: boolean;
  dataPathways: boolean;
  threatVectors: boolean;
  autoRotate: boolean;
}

export interface SystemConfigState {
  backendMode: 'simulated' | 'fastapi-bridge';
  apiBaseUrl: string;
  ed25519RotationHours: number;
  maxDelegationDepth: number;
  autoQuarantineOnDecoy: boolean;
  strictDlpInspection: boolean;
  evidenceRetentionDays: number;
  integrations: {
    id: string;
    name: string;
    category: string;
    connected: boolean;
    endpoint: string;
  }[];
}
