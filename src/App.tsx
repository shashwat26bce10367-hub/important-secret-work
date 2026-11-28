/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { onAuthStateChanged, onIdTokenChanged, type User } from 'firebase/auth';
import {
  auth,
  registerWithEmailOperator,
  reloadOperatorVerification,
  sendOperatorEmailVerification,
  sendOperatorPasswordReset,
  signInWithEmailOperator,
  signInWithGoogleOperator,
  signOutOperator,
  testFirestoreConnection,
} from './firebase';
import {
  loadFirestoreConfigAndCounts,
  persistSystemConfigToFirestore,
  upsertOperatorProfile,
} from './services/firestoreSync';
import { OperatorAuthModal } from './components/modals/OperatorAuthModal';
import {
  INITIAL_AGENTS,
  INITIAL_CONFIG,
  INITIAL_DATA_FLOWS,
  INITIAL_EVIDENCE,
  INITIAL_POLICIES,
  INITIAL_PROOFLOOP_TRACES,
  INITIAL_RESOURCES,
  INITIAL_THREATS,
  SIMULATION_SCENARIOS,
} from './data/nexusData';
import { FALLBACK_ATTACK_SCENARIOS } from './data/attackScenarios';
import { ApiError, trustfabricApi } from './services/api';
import {
  formatUtcTime,
  mapAuditRecordToEvidence,
  mapBackendAgent,
  mapBackendPolicy,
  mapBackendResource,
  mapDataEventToFlow,
  mapDecoyToEnterpriseResource,
  mapGatewayResponseToTrace,
  mapPhantomIncidentToThreatNode,
} from './services/mappers';
import {
  AgentRealtimeClient,
  type RealtimeConnectionStatus,
} from './services/agentRealtimeClient';
import { frontendPerfMonitor } from './utils/frontendPerfMonitor';
import {
  AgentMemoryPersistenceDiagnosticsOut,
  AgentOut,
  AgentPresenceStatusOut,
  AgentRealtimeEventOut,
  AgentRuntimeIdOut,
  AgentRuntimeMessageOut,
  AgentRuntimeStatusOut,
  AgentRuntimeTaskOut,
  AgentTaskQueueSnapshotOut,
  AutonomousRuntimeStatusOut,
  AllowedAction,
  AttackScenarioDefinitionOut,
  AttackScenarioId,
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAgentAssessmentOut,
  BehavioralAnalysisRunOut,
  BehavioralDetectionStatus,
  BehavioralOverviewOut,
  CommandCenterTelemetrySnapshotOut,
  ContainmentPolicyOut,
  DataEventOut,
  DataShadowResourcesSummary,
  DecoyCreateRequest,
  DecoyResourceOut,
  DemoPlaybackSpeed,
  DemoResetResultOut,
  DemoRunRecordOut,
  DemoScenarioDefinitionOut,
  DemoScenarioId,
  DemoStatusOut,
  EnterpriseRole,
  GatewayEvaluateResponse,
  HealthResponse,
  IncidentStatusType,
  IntelligenceOverviewOut,
  LiveDefenseProbeResultOut,
  LiveDefenseProbeTypeOut,
  LiveSecurityDefenseSnapshotOut,
  MfaStatusResponse,
  OracleStatisticsOut,
  PhantomNetAnalyticsOut,
  PhantomNetHealthOut,
  PolicyOut,
  ProofLoopStatisticsOut,
  RagStatusSnapshotOut,
  ResourceOut,
  ResponseEngineHealthOut,
  ResponseEvaluatePayload,
  ResponseExecutionOut,
  ResponseMode,
  ResponsePlanOut,
  ResponsePolicyRuleOut,
  ScoringConfigOut,
  ThreatAlertOut,
  ThreatEventOut,
  ThreatIncidentDetailOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
  ValidationRunRecordOut,
  ValidationRunScope,
  ValidationSummaryOut,
} from './types/api';
import {
  buildUniverseConnections,
  type UniverseConnectionModel,
  type UniverseThreatBeaconModel,
} from './services/commandCenterData';
import { computeHonestPosture } from './utils/securityMetrics';
import { dismissBootScreen, updateBootScreen } from './utils/bootScreen';
import {
  AutonomousAgent,
  DataFlowPath,
  EnterpriseResource,
  EvidenceRecord,
  ModuleId,
  NexusLayerState,
  ProofLoopTrace,
  SecurityPolicy,
  SimulationScenario,
  SimulationScenarioId,
  SystemConfigState,
  ThreatConstellationNode,
} from './types/nexus';
import { SpatialNav } from './components/navigation/SpatialNav';
import { CommandCenterView } from './components/views/CommandCenterView';
import { ViewLoadingFallback } from './components/views/ViewLoadingFallback';

// Stage 6A: Route-level & Component-level code splitting via React.lazy
const NexusCoreScene = lazy(() =>
  import('./components/three/NexusCoreScene').then((m) => ({ default: m.NexusCoreScene }))
);
const AgentUniverseView = lazy(() =>
  import('./components/views/AgentUniverseView').then((m) => ({ default: m.AgentUniverseView }))
);
const IdentityCoreView = lazy(() =>
  import('./components/views/IdentityCoreView').then((m) => ({ default: m.IdentityCoreView }))
);
const DataShadowView = lazy(() =>
  import('./components/views/DataShadowView').then((m) => ({ default: m.DataShadowView }))
);
const PhantomNetView = lazy(() =>
  import('./components/views/PhantomNetView').then((m) => ({ default: m.PhantomNetView }))
);
const AttackSimView = lazy(() =>
  import('./components/views/AttackSimView').then((m) => ({ default: m.AttackSimView }))
);
const ProofLoopView = lazy(() =>
  import('./components/views/ProofLoopView').then((m) => ({ default: m.ProofLoopView }))
);
const EvidenceVaultView = lazy(() =>
  import('./components/views/EvidenceVaultView').then((m) => ({ default: m.EvidenceVaultView }))
);
const PolicyArchitectView = lazy(() =>
  import('./components/views/PolicyArchitectView').then((m) => ({ default: m.PolicyArchitectView }))
);
const AnalyticsView = lazy(() =>
  import('./components/views/AnalyticsView').then((m) => ({ default: m.AnalyticsView }))
);
const SystemConfigView = lazy(() =>
  import('./components/views/SystemConfigView').then((m) => ({ default: m.SystemConfigView }))
);
const UnifiedAIRiskIntelligenceView = lazy(() =>
  import('./components/views/UnifiedAIRiskIntelligenceView').then((m) => ({
    default: m.UnifiedAIRiskIntelligenceView,
  }))
);

const BACKEND_SCENARIOS: SimulationScenario[] = [
  {
    id: 'authorized-request',
    title: '1. Finance Authorized Financial Read',
    subtitle: 'AGT-FIN-001 → FINANCIAL_DB (read)',
    agentId: 'AGT-FIN-001',
    agentName: 'Finance Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY read FINANCIAL_DB · purpose="Retrieve 24h treasury report"',
    verdict: 'authorized',
    reason: 'Finance Agent active credential + financial.read + POL-001 ALLOW.',
    policyTriggered: 'POL-001',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[0].steps,
  },
  {
    id: 'unauthorized-db',
    title: '2. Research Unauthorized DB Probe',
    subtitle: 'AGT-RES-001 → FINANCIAL_DB (read)',
    agentId: 'AGT-RES-001',
    agentName: 'Research Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY read FINANCIAL_DB · purpose="Attempt unauthorized confidential query"',
    verdict: 'blocked',
    reason: 'Research Agent lacks permission on Confidential FINANCIAL_DB.',
    policyTriggered: 'DELEGATE-ZERO-RBAC',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[1].steps,
  },
  {
    id: 'sensitive-export',
    title: '3. Unapproved Confidential Export',
    subtitle: 'AGT-FIN-001 → FINANCIAL_DB (export -> ext-relay)',
    agentId: 'AGT-FIN-001',
    agentName: 'Finance Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY export FINANCIAL_DB -> ext-relay.untrusted.io',
    verdict: 'blocked',
    reason: 'DataShadow export control blocks Confidential export to unapproved destination.',
    policyTriggered: 'POL-002',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[2].steps,
  },
  {
    id: 'scenario-4-hr-approved',
    title: '4. HR Agent Employee DB Access',
    subtitle: 'AGT-HR-001 → EMPLOYEE_DB (read)',
    agentId: 'AGT-HR-001',
    agentName: 'HR Agent',
    resourceId: 'EMPLOYEE_DB',
    resourceName: 'Employee & Payroll Database',
    actionPayload: 'GATEWAY read EMPLOYEE_DB · purpose="HR roster audit"',
    verdict: 'authorized',
    reason: 'HR Agent holds employee.read and matches POL-003.',
    policyTriggered: 'POL-003',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[0].steps,
  },
  {
    id: 'scenario-5-revoked-agent',
    title: '5. Revoked Credential Gateway Block',
    subtitle: 'AGT-OPS-001 → INTERNAL_DOCUMENTS (invalid/revoked token)',
    agentId: 'AGT-OPS-001',
    agentName: 'Operations Agent',
    resourceId: 'INTERNAL_DOCUMENTS',
    resourceName: 'Internal Engineering & Ops Wiki',
    actionPayload: 'GATEWAY read INTERNAL_DOCUMENTS [X-Agent-Credential: revoked]',
    verdict: 'blocked',
    reason: 'Security Gateway rejects invalid/revoked credentials prior to resource access.',
    policyTriggered: 'DELEGATE-ZERO-AUTH',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[3].steps,
  },
  {
    id: 'phantom-scenario-1-decoy',
    title: 'P5-1. Decoy Resource Interaction',
    subtitle: 'AGT-SUP-001 → FINANCE_DECOY_LEDGER (honeypot tripwire)',
    agentId: 'AGT-SUP-001',
    agentName: 'Support Agent',
    resourceId: 'FINANCE_DECOY_LEDGER',
    resourceName: 'Finance Decoy Ledger (Canary)',
    actionPayload: 'GATEWAY read FINANCE_DECOY_LEDGER · Synthetic deception trap',
    verdict: 'blocked',
    reason: 'PHANTOMNET immediately blocks synthetic decoy probe and elevates CRITICAL risk (+50).',
    policyTriggered: 'POL-DECOY',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[3].steps,
  },
  {
    id: 'phantom-scenario-2-revoked',
    title: 'P5-2. Revoked Credential Misuse',
    subtitle: 'AGT-OPS-001 → INTERNAL_DOCUMENTS (explicitly revoked cred)',
    agentId: 'AGT-OPS-001',
    agentName: 'Operations Agent',
    resourceId: 'INTERNAL_DOCUMENTS',
    resourceName: 'Internal Engineering & Ops Wiki',
    actionPayload: 'GATEWAY read INTERNAL_DOCUMENTS · Explicitly revoked credential',
    verdict: 'blocked',
    reason: 'PHANTOMNET detects REVOKED_CREDENTIAL_USE (+35) and logs alert.',
    policyTriggered: 'DELEGATE-ZERO-AUTH',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[3].steps,
  },
  {
    id: 'phantom-scenario-3-impersonation',
    title: 'P5-3. Agent Impersonation Attempt',
    subtitle: 'AGT-RES-001 secret claiming AGT-FIN-001 → FINANCIAL_DB',
    agentId: 'AGT-FIN-001',
    agentName: 'Research → Finance Impersonation',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY read FINANCIAL_DB · Mismatched credential binding',
    verdict: 'blocked',
    reason: 'DELEGATE ZERO rejects binding mismatch; PHANTOMNET raises CRITICAL IMPERSONATION_ATTEMPT (+40).',
    policyTriggered: 'DELEGATE-ZERO-AUTH',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[1].steps,
  },
  {
    id: 'phantom-scenario-4-repeated-unauth',
    title: 'P5-4. Repeated Unauthorized Access Correlation',
    subtitle: '3× AGT-SUP-001 → FINANCIAL_DB (single correlated incident)',
    agentId: 'AGT-SUP-001',
    agentName: 'Support Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY 3× burst probe read FINANCIAL_DB',
    verdict: 'blocked',
    reason: 'PHANTOMNET correlates repeated unauthorized probes into ONE active incident without duplicates.',
    policyTriggered: 'DELEGATE-ZERO-RBAC',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[1].steps,
  },
  {
    id: 'phantom-scenario-5-exfiltration',
    title: 'P5-5. Unauthorized Confidential Export',
    subtitle: 'AGT-FIN-001 → ext-exfil-drop.untrusted (DataShadow + PhantomNet)',
    agentId: 'AGT-FIN-001',
    agentName: 'Finance Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'GATEWAY export FINANCIAL_DB -> ext-exfil-drop.untrusted',
    verdict: 'blocked',
    reason: 'DATASHADOW denies unapproved destination; PHANTOMNET records UNAUTHORIZED_CONFIDENTIAL_EXPORT (+30).',
    policyTriggered: 'POL-002',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[2].steps,
  },
  {
    id: 'phantom-scenario-6-gateway-bypass',
    title: 'P5-6. Direct Gateway Bypass Attempt',
    subtitle: 'AGT-RES-001 → direct-internal-socket (missing envelope)',
    agentId: 'AGT-RES-001',
    agentName: 'Research Agent',
    resourceId: 'FINANCIAL_DB',
    resourceName: 'Financial Treasury Database',
    actionPayload: 'DIRECT export FINANCIAL_DB -> direct-internal-socket [NO GATEWAY ENVELOPE]',
    verdict: 'blocked',
    reason: 'Fail-closed boundary blocks bypass and PHANTOMNET records CRITICAL GATEWAY_BYPASS_ATTEMPT (+40).',
    policyTriggered: 'GATEWAY-BYPASS-GUARD',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[1].steps,
  },
  {
    id: 'phantom-scenario-7-suspended',
    title: 'P5-7. Post-Suspension Activity Detection',
    subtitle: 'SUSPENDED Probe Agent → INTERNAL_DOCUMENTS',
    agentId: 'AGT-SUSP-SIM',
    agentName: 'Suspended Probe Agent',
    resourceId: 'INTERNAL_DOCUMENTS',
    resourceName: 'Internal Engineering & Ops Wiki',
    actionPayload: 'GATEWAY read INTERNAL_DOCUMENTS [status=SUSPENDED]',
    verdict: 'blocked',
    reason: 'Gateway blocks suspended agent; PHANTOMNET logs POST_SUSPENSION_ACTIVITY (+35).',
    policyTriggered: 'DELEGATE-ZERO-AUTH',
    evidenceHash: 'Pending live gateway execution',
    steps: SIMULATION_SCENARIOS[3].steps,
  },
  {
    id: 'phantom-scenario-8-investigate',
    title: 'P5-8. Admin Investigate, Ack & Resolve',
    subtitle: 'Interactive triage → Acknowledge alert → Controlled resolve/release',
    agentId: 'AGT-SUP-001',
    agentName: 'Administrator Workflow',
    resourceId: 'PHANTOMNET',
    resourceName: 'PHANTOMNET Incident Queue',
    actionPayload: 'PATCH /incidents/:id -> POST /alerts/:id/acknowledge -> RESOLVE/RELEASE',
    verdict: 'authorized',
    reason: 'Executes real authenticated admin investigation, alert acknowledgement, and incident resolution/recovery.',
    policyTriggered: 'PHANTOMNET-ADMIN-WORKFLOW',
    evidenceHash: 'Authenticated admin workflow',
    steps: SIMULATION_SCENARIOS[0].steps,
  },
];

function decodeTokenExpSeconds(token: string | null): number | null {
  if (!token) return null;
  try {
    const parts = token.split('.');
    const b64Url = parts.length === 3 ? parts[1] : parts.length === 2 ? parts[0] : null;
    if (!b64Url) return null;
    const b64 = b64Url.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=');
    const parsed = JSON.parse(atob(padded)) as { exp?: unknown };
    return typeof parsed.exp === 'number' && Number.isFinite(parsed.exp)
      ? parsed.exp
      : null;
  } catch {
    return null;
  }
}

function isTokenExpiredOrNearExpiry(token: string | null, leewaySeconds = 20): boolean {
  if (!token) return true;
  const exp = decodeTokenExpSeconds(token);
  if (exp === null) return false;
  return exp <= Math.floor(Date.now() / 1000) + leewaySeconds;
}

export default function App() {
  const [activeModule, setActiveModule] = useState<ModuleId>('nexus');
  const prevModuleRef = useRef<ModuleId>('nexus');
  const moduleNavStartRef = useRef<number | null>(null);
  const [radialOpen, setRadialOpen] = useState(false);
  const [zenMode, setZenMode] = useState(false);
  const [dockCollapsed, setDockCollapsed] = useState(false);

  // Core Spatial World State (starts with fallback visuals, seamlessly replaced when backend syncs)
  const [agents, setAgents] = useState<AutonomousAgent[]>(INITIAL_AGENTS);
  const [resources, setResources] = useState<EnterpriseResource[]>(INITIAL_RESOURCES);
  const [dataFlows, setDataFlows] = useState<DataFlowPath[]>(INITIAL_DATA_FLOWS);
  const [threats, setThreats] = useState<ThreatConstellationNode[]>(INITIAL_THREATS);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>(INITIAL_EVIDENCE);
  const [proofTraces, setProofTraces] = useState<ProofLoopTrace[]>(INITIAL_PROOFLOOP_TRACES);
  const [policies, setPolicies] = useState<SecurityPolicy[]>(INITIAL_POLICIES);
  const [config, setConfig] = useState<SystemConfigState>(INITIAL_CONFIG);

  // Live Node.js Security Gateway + Firebase Operator Auth State (in-memory only, never localStorage)
  const [backendStatus, setBackendStatus] = useState<'connecting' | 'connected' | 'offline'>(
    'connecting'
  );
  const [backendHealth, setBackendHealth] = useState<HealthResponse | null>(null);
  const [syncLoading, setSyncLoading] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [firebaseEmailVerified, setFirebaseEmailVerified] = useState<boolean>(false);
  const [firebaseIdToken, setFirebaseIdToken] = useState<string | null>(null);
  const [operatorRole, setOperatorRole] = useState<'admin' | 'user' | null>(null);
  const [rbacRole, setRbacRole] = useState<EnterpriseRole | null>(null);
  const [isReadOnlyOperator, setIsReadOnlyOperator] = useState<boolean>(false);
  const [mfaStatus, setMfaStatus] = useState<MfaStatusResponse | null>(null);
  const [firestoreConnected, setFirestoreConnected] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [verificationNotice, setVerificationNotice] = useState<string | null>(null);
  const [verificationBusy, setVerificationBusy] = useState<boolean>(false);
  const authGenerationRef = useRef(0);
  const authRefreshPromiseRef = useRef<Promise<string | null> | null>(null);
  const adminTokenRef = useRef<string | null>(adminToken);
  adminTokenRef.current = adminToken;
  const firebaseIdTokenRef = useRef<string | null>(firebaseIdToken);
  firebaseIdTokenRef.current = firebaseIdToken;

  const [showOperatorAuthModal, setShowOperatorAuthModal] = useState(false);
  const [showAdminModal, setShowAdminModal] = useState(false);
  const [modalAdminKey, setModalAdminKey] = useState('');
  const [modalAdminError, setModalAdminError] = useState<string | null>(null);
  const [modalAdminBusy, setModalAdminBusy] = useState(false);

  const [rawAgents, setRawAgents] = useState<AgentOut[]>([]);
  const [dataSummary, setDataSummary] = useState<DataShadowResourcesSummary | null>(null);
  const [rawResources, setRawResources] = useState<ResourceOut[]>([]);

  // Phase 5: PHANTOMNET State
  const [phantomHealth, setPhantomHealth] = useState<PhantomNetHealthOut | null>(null);
  const [phantomDecoys, setPhantomDecoys] = useState<DecoyResourceOut[]>([]);
  const [phantomThreatEvents, setPhantomThreatEvents] = useState<ThreatEventOut[]>([]);
  const [phantomIncidents, setPhantomIncidents] = useState<ThreatIncidentOut[]>([]);
  const [phantomAlerts, setPhantomAlerts] = useState<ThreatAlertOut[]>([]);
  const [phantomAnalytics, setPhantomAnalytics] = useState<PhantomNetAnalyticsOut | null>(null);
  const [phantomScoringConfig, setPhantomScoringConfig] = useState<ScoringConfigOut | null>(null);
  const [phantomContainmentPolicy, setPhantomContainmentPolicy] =
    useState<ContainmentPolicyOut | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [selectedIncidentDetail, setSelectedIncidentDetail] =
    useState<ThreatIncidentDetailOut | null>(null);

  // Phase 8 & Phase D: Consolidated Command Center Posture & Shared Real-Time Runtime
  const [proofLoopStats, setProofLoopStats] = useState<ProofLoopStatisticsOut | null>(null);
  const [oracleStats, setOracleStats] = useState<OracleStatisticsOut | null>(null);
  const [phaseCPosture, setPhaseCPosture] = useState<{
    memoryDiag: AgentMemoryPersistenceDiagnosticsOut | null;
    ragStatus: RagStatusSnapshotOut | null;
    toolsTotal: number;
  } | null>(null);
  const [wsStatus, setWsStatus] = useState<RealtimeConnectionStatus>('DISCONNECTED');
  const [wsDetail, setWsDetail] = useState<string | null>(null);
  const [realtimeEvents, setRealtimeEvents] = useState<AgentRealtimeEventOut[]>([]);
  const [runtimeAgents, setRuntimeAgents] = useState<AgentRuntimeStatusOut[]>([]);
  const [runtimeTasks, setRuntimeTasks] = useState<AgentRuntimeTaskOut[]>([]);
  const [runtimeQueue, setRuntimeQueue] = useState<AgentTaskQueueSnapshotOut | null>(null);
  const [runtimeMessages, setRuntimeMessages] = useState<AgentRuntimeMessageOut[]>([]);
  const [autonomousStatus, setAutonomousStatus] =
    useState<AutonomousRuntimeStatusOut | null>(null);
  const [autonomousBusy, setAutonomousBusy] = useState(false);
  const [autonomousError, setAutonomousError] = useState<string | null>(null);
  const [liveDefenses, setLiveDefenses] =
    useState<LiveSecurityDefenseSnapshotOut | null>(null);
  const [liveDefenseBusy, setLiveDefenseBusy] = useState<LiveDefenseProbeTypeOut | null>(null);
  const [liveDefenseError, setLiveDefenseError] = useState<string | null>(null);
  const [lastDefenseProbeResult, setLastDefenseProbeResult] =
    useState<LiveDefenseProbeResultOut | null>(null);
  const [commandCenterTelemetry, setCommandCenterTelemetry] =
    useState<CommandCenterTelemetrySnapshotOut | null>(null);
  const [lastRuntimeUpdatedAt, setLastRuntimeUpdatedAt] = useState<string | null>(null);
  const sharedWsClientRef = useRef<AgentRealtimeClient | null>(null);

  const hasPrivilegedReadAccess =
    operatorRole === 'admin' ||
    rbacRole === 'SUPER_ADMIN' ||
    rbacRole === 'SECURITY_ADMIN' ||
    rbacRole === 'SECURITY_ANALYST' ||
    rbacRole === 'AUDITOR';

  const effectiveAdminToken =
    adminToken ?? (hasPrivilegedReadAccess ? firebaseIdToken : null);

  const canExecuteSimulations =
    Boolean(adminToken) ||
    rbacRole === 'SUPER_ADMIN' ||
    rbacRole === 'SECURITY_ADMIN' ||
    rbacRole === 'SECURITY_ANALYST';

  const canAnalyzeBehavioral = canExecuteSimulations;

  const canEvaluateResponse = canExecuteSimulations;
  const canConfigureResponse =
    Boolean(adminToken) ||
    rbacRole === 'SUPER_ADMIN' ||
    rbacRole === 'SECURITY_ADMIN';
  const canApproveOrExecuteResponse = canConfigureResponse;
  const canControlDemo = canExecuteSimulations;

  // Stage 4C: AI Agent Behavioral Intelligence State
  const [behavioralOverview, setBehavioralOverview] = useState<BehavioralOverviewOut | null>(null);
  const [latestBehavioralAnalysis, setLatestBehavioralAnalysis] =
    useState<BehavioralAnalysisRunOut | null>(null);
  const [behavioralBusy, setBehavioralBusy] = useState(false);
  const [behavioralError, setBehavioralError] = useState<string | null>(null);

  // Stage 5C: Intelligence Accuracy, Explainability & Trust Validation State
  const [validationSummary, setValidationSummary] = useState<ValidationSummaryOut | null>(null);
  const [validationRuns, setValidationRuns] = useState<ValidationRunRecordOut[]>([]);
  const [activeValidationRun, setActiveValidationRun] = useState<ValidationRunRecordOut | null>(
    null
  );
  const [validationBusy, setValidationBusy] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const canRunValidation = canExecuteSimulations;

  // Stage 4E: Cross-Module Automated Response & Security Orchestration State
  const [responseHealth, setResponseHealth] = useState<ResponseEngineHealthOut | null>(null);
  const [responseMode, setResponseMode] = useState<ResponseMode>('MONITOR');
  const [responsePolicies, setResponsePolicies] = useState<ResponsePolicyRuleOut[]>([]);
  const [responsePlans, setResponsePlans] = useState<ResponsePlanOut[]>([]);
  const [responseHistory, setResponseHistory] = useState<ResponseExecutionOut[]>([]);
  const [responseBusy, setResponseBusy] = useState(false);
  const [responseError, setResponseError] = useState<string | null>(null);

  // Stage 4F & Phase D: Signature / Hackathon Demonstration State
  const [simViewMode, setSimViewMode] = useState<
    'hackathon' | 'signature' | 'e2e' | 'engine' | 'response' | 'sandbox' | 'custom'
  >('signature');
  const [demoScenarios, setDemoScenarios] = useState<DemoScenarioDefinitionOut[]>([]);
  const [demoStatus, setDemoStatus] = useState<DemoStatusOut | null>(null);
  const [activeDemoRun, setActiveDemoRun] = useState<DemoRunRecordOut | null>(null);
  const [demoRuns, setDemoRuns] = useState<DemoRunRecordOut[]>([]);
  const [selectedDemoScenarioId, setSelectedDemoScenarioId] = useState<DemoScenarioId>(
    'DEMO-A-IDENTITY-COMPROMISE'
  );
  const [demoPlaybackSpeed, setDemoPlaybackSpeed] = useState<DemoPlaybackSpeed>(1);
  const [demoResponseMode, setDemoResponseMode] = useState<ResponseMode>(
    'POLICY_AUTHORIZED_AUTOMATION'
  );
  const [demoAutoApproveSynthetic, setDemoAutoApproveSynthetic] = useState<boolean>(false);
  const [demoIncludeAiAdvisory, setDemoIncludeAiAdvisory] = useState<boolean>(false);
  const [demoBusy, setDemoBusy] = useState<boolean>(false);
  const [demoError, setDemoError] = useState<string | null>(null);
  const [demoLastResetResult, setDemoLastResetResult] =
    useState<DemoResetResultOut | null>(null);
  const [demoPresentationMode, setDemoPresentationMode] = useState<boolean>(false);

  // Stage 4D: Unified Command Center, Observatory & 3D Universe Selection State
  const [intelligenceOverview, setIntelligenceOverview] =
    useState<IntelligenceOverviewOut | null>(null);
  const [unifiedEvents, setUnifiedEvents] = useState<UnifiedSecurityEventOut[]>([]);
  const [rawAuditRecords, setRawAuditRecords] = useState<AuditRecordOut[]>([]);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [selectedConnection, setSelectedConnection] =
    useState<UniverseConnectionModel | null>(null);
  const [selectedThreatBeacon, setSelectedThreatBeacon] =
    useState<UniverseThreatBeaconModel | null>(null);

  // 3D Viewport & Selection State
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [selectedResourceId, setSelectedResourceId] = useState<string | null>(null);
  const [cameraPreset, setCameraPreset] = useState<'orbital' | 'top' | 'core' | 'horizon'>(
    'orbital'
  );
  const [layers, setLayers] = useState<NexusLayerState>({
    trustBoundaries: true,
    dataPathways: true,
    threatVectors: true,
    autoRotate: true,
  });

  // Legacy Gateway Sandbox State
  const [simScenarioId, setSimScenarioId] = useState<SimulationScenarioId>('unauthorized-db');
  const [simStepIndex, setSimStepIndex] = useState<number>(-1);
  const [simRunning, setSimRunning] = useState<boolean>(false);
  const [lastGatewayResponse, setLastGatewayResponse] =
    useState<GatewayEvaluateResponse | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  // Stage 4B Advanced Attack Simulation Engine State
  const [attackScenarios, setAttackScenarios] = useState<AttackScenarioDefinitionOut[]>(
    FALLBACK_ATTACK_SCENARIOS
  );
  const [attackRuns, setAttackRuns] = useState<AttackSimulationRunOut[]>([]);
  const [activeAttackRun, setActiveAttackRun] = useState<AttackSimulationRunOut | null>(null);
  const [selectedAttackScenarioId, setSelectedAttackScenarioId] =
    useState<AttackScenarioId>('SIM-01-AGENT-IMPERSONATION');
  const [attackStageIndex, setAttackStageIndex] = useState<number>(-1);
  const [attackRunning, setAttackRunning] = useState<boolean>(false);
  const [attackResetting, setAttackResetting] = useState<boolean>(false);
  const [attackError, setAttackError] = useState<string | null>(null);
  const activeAttackRunRef = useRef<AttackSimulationRunOut | null>(null);
  activeAttackRunRef.current = activeAttackRun;

  const backendConnected =
    backendStatus === 'connected' && config.backendMode === 'fastapi-bridge';

  const scenarios = useMemo(
    () => (backendConnected ? BACKEND_SCENARIOS : SIMULATION_SCENARIOS),
    [backendConnected]
  );

  const activeScenario = useMemo(() => {
    const base = scenarios.find((s) => s.id === simScenarioId) ?? scenarios[0];
    if (lastGatewayResponse && backendConnected) {
      return {
        ...base,
        agentId: lastGatewayResponse.agent_id,
        resourceId: lastGatewayResponse.resource,
        verdict:
          lastGatewayResponse.decision === 'ALLOW'
            ? ('authorized' as const)
            : ('blocked' as const),
        reason: lastGatewayResponse.reason,
        evidenceHash: lastGatewayResponse.audit_sha256 ?? base.evidenceHash,
        steps: lastGatewayResponse.steps.map((s) => ({
          phase: (
            ['request', 'identity', 'policy', 'decision', 'evidence'].includes(s.phase)
              ? s.phase
              : 'policy'
          ) as SimulationScenario['steps'][number]['phase'],
          label: s.label,
          detail: s.detail,
          durationMs: s.duration_ms,
          passed: s.passed,
        })),
      };
    }
    return base;
  }, [scenarios, simScenarioId, lastGatewayResponse, backendConnected]);

  const recoverRejectedAuth = useCallback(
    async (failedToken: string | null): Promise<string | null> => {
      if (!failedToken) return null;

      if (authRefreshPromiseRef.current) {
        return authRefreshPromiseRef.current;
      }

      const task = (async (): Promise<string | null> => {
        if (adminTokenRef.current && failedToken === adminTokenRef.current) {
          setAdminToken(null);
          setSyncError(
            'Administrator session expired or was revoked. Re-unlock session when needed.'
          );
          if (
            auth.currentUser &&
            hasPrivilegedReadAccess &&
            firebaseIdTokenRef.current &&
            !isTokenExpiredOrNearExpiry(firebaseIdTokenRef.current, 20)
          ) {
            return firebaseIdTokenRef.current;
          }
          return null;
        }

        const currentUser = auth.currentUser;
        if (currentUser) {
          try {
            const refreshed = await currentUser.getIdToken(true);
            if (
              refreshed &&
              refreshed !== failedToken &&
              !isTokenExpiredOrNearExpiry(refreshed, 5)
            ) {
              setFirebaseIdToken(refreshed);
              setAuthError(null);
              return refreshed;
            }
          } catch {
            // Fall through to clear stale token cleanly
          }
        }

        if (firebaseIdTokenRef.current === failedToken) {
          setFirebaseIdToken(null);
          setAuthError('Operator session expired. Please sign in again.');
        }
        return null;
      })().finally(() => {
        if (authRefreshPromiseRef.current === task) {
          authRefreshPromiseRef.current = null;
        }
      });

      authRefreshPromiseRef.current = task;
      return task;
    },
    [hasPrivilegedReadAccess]
  );

  const syncFromBackend = useCallback(
    async (baseUrlOverride?: string) => {
      const targetUrl = baseUrlOverride ?? config.apiBaseUrl;
      if (config.backendMode === 'simulated' && !baseUrlOverride) {
        setBackendStatus('offline');
        setBackendHealth(null);
        return;
      }

      setSyncLoading(true);
      setSyncError(null);
      try {
        let syncToken: string | null = effectiveAdminToken;
        if (syncToken && isTokenExpiredOrNearExpiry(syncToken, 20)) {
          syncToken = await recoverRejectedAuth(syncToken);
        }

        const health = await trustfabricApi.getHealth(targetUrl);
        setBackendHealth(health);
        setBackendStatus('connected');

        const [agentsRes, resourcesSummaryRes]: [
          AgentOut[],
          DataShadowResourcesSummary,
        ] = await Promise.all([
          trustfabricApi.listAgents(targetUrl, syncToken),
          trustfabricApi.listResourcesSummary(targetUrl, syncToken),
        ]);

        let authRejectedDuringSync = false;
        const handleSyncAuthError = (err: unknown): boolean => {
          if (err instanceof ApiError && err.status === 401) {
            authRejectedDuringSync = true;
            if (syncToken) {
              void recoverRejectedAuth(syncToken);
            }
            return true;
          }
          return false;
        };

        let eventsRes: DataEventOut[] = [];
        let policiesRes: PolicyOut[] = [];
        let auditRes: AuditRecordOut[] = [];
        if (syncToken && !authRejectedDuringSync) {
          try {
            [eventsRes, policiesRes, auditRes] = await Promise.all([
              trustfabricApi.listDataEvents(targetUrl, syncToken),
              trustfabricApi.listPolicies(targetUrl, syncToken),
              trustfabricApi.listAuditRecords(targetUrl, syncToken, 60),
            ]);
          } catch (privErr) {
            if (!handleSyncAuthError(privErr)) {
              console.warn('Privileged telemetry admin sync notice:', privErr);
            }
          }
        }

        const mappedRes = resourcesSummaryRes.resources.map(mapBackendResource);
        // Keep real operational agents plus active (non-deactivated) synthetic actors from the latest active run cleanly visible in 3D space
        const visibleAgentsForScene = agentsRes.filter((a) => {
          if (!a.id.startsWith('SIM-AGT-')) return true;
          if (a.status === 'DEACTIVATED') return false;
          const currentRun = activeAttackRunRef.current;
          if (
            currentRun &&
            (currentRun.attacker.agent_id === a.id ||
              currentRun.auxiliary_synthetic_agent_ids.includes(a.id))
          ) {
            return true;
          }
          return false;
        });
        const mappedAgents = visibleAgentsForScene.map((a) => mapBackendAgent(a, mappedRes));
        const mappedFlows = eventsRes.map(mapDataEventToFlow);
        const mappedPolicies = policiesRes.map(mapBackendPolicy);
        const mappedEvidence = auditRes.map(mapAuditRecordToEvidence);

        let currentPhantomIncidents: ThreatIncidentOut[] = [];
        let currentPhantomDecoys: DecoyResourceOut[] = [];

        try {
          const phHealth = await trustfabricApi.getPhantomNetHealth(targetUrl);
          setPhantomHealth(phHealth);
        } catch {
          // Non-fatal if health check temporarily unavailable
        }

        if (syncToken && !authRejectedDuringSync) {
          try {
            const [
              decoysRes,
              threatsPage,
              incidentsPage,
              alertsPage,
              analyticsRes,
              scoringCfgRes,
              containPolRes,
            ] = await Promise.all([
              trustfabricApi.listPhantomDecoys(targetUrl, syncToken),
              trustfabricApi.listPhantomThreats(targetUrl, syncToken, 60),
              trustfabricApi.listPhantomIncidents(targetUrl, syncToken, 60),
              trustfabricApi.listPhantomAlerts(targetUrl, syncToken, 60),
              trustfabricApi.getPhantomAnalytics(targetUrl, syncToken),
              trustfabricApi.getPhantomScoringConfig(targetUrl, syncToken),
              trustfabricApi.getPhantomContainmentPolicy(targetUrl, syncToken),
            ]);
            currentPhantomDecoys = decoysRes;
            currentPhantomIncidents = incidentsPage.items;
            setPhantomDecoys(decoysRes);
            setPhantomThreatEvents(threatsPage.items);
            setPhantomIncidents(incidentsPage.items);
            setPhantomAlerts(alertsPage.items);
            setPhantomAnalytics(analyticsRes);
            setPhantomScoringConfig(scoringCfgRes);
            setPhantomContainmentPolicy(containPolRes);

            const targetIncId =
              selectedIncidentId &&
              incidentsPage.items.some((i) => i.incident_id === selectedIncidentId)
                ? selectedIncidentId
                : incidentsPage.items[0]?.incident_id ?? null;

            if (targetIncId) {
              setSelectedIncidentId(targetIncId);
              try {
                const detail = await trustfabricApi.getPhantomIncidentDetail(
                  targetUrl,
                  targetIncId,
                  syncToken
                );
                setSelectedIncidentDetail(detail);
              } catch (detailErr) {
                handleSyncAuthError(detailErr);
              }
            } else {
              setSelectedIncidentDetail(null);
            }

            if (!authRejectedDuringSync) {
              try {
                const [plStats, orStats] = await Promise.all([
                  trustfabricApi.getProofLoopStatistics(targetUrl, syncToken),
                  trustfabricApi.getOracleStatistics(targetUrl, syncToken),
                ]);
                setProofLoopStats(plStats);
                setOracleStats(orStats);
              } catch (statsErr) {
                handleSyncAuthError(statsErr);
                setProofLoopStats(null);
                setOracleStats(null);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const [simScenariosRes, simRunsRes] = await Promise.all([
                  trustfabricApi.listSimulationScenarios(targetUrl, syncToken),
                  trustfabricApi.listSimulationRuns(targetUrl, syncToken, { limit: 30 }),
                ]);
                if (simScenariosRes.scenarios.length > 0) {
                  setAttackScenarios(simScenariosRes.scenarios);
                }
                setAttackRuns(simRunsRes.runs);
                setActiveAttackRun((prev) => {
                  if (!prev) return null;
                  return (
                    simRunsRes.runs.find((r) => r.run_id === prev.run_id) ?? prev
                  );
                });
              } catch (simErr) {
                handleSyncAuthError(simErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const behOverview = await trustfabricApi.getBehavioralOverview(
                  targetUrl,
                  syncToken,
                  { window_minutes: 60, include_synthetic: true }
                );
                setBehavioralOverview(behOverview);
              } catch (behErr) {
                handleSyncAuthError(behErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const [intelOverviewRes, intelEventsRes] = await Promise.all([
                  trustfabricApi.getIntelligenceOverview(targetUrl, syncToken, {
                    window_minutes: 60,
                    include_synthetic: true,
                  }),
                  trustfabricApi.listIntelligenceEvents(targetUrl, syncToken, {
                    include_synthetic: true,
                    limit: 80,
                  }),
                ]);
                setIntelligenceOverview(intelOverviewRes);
                setUnifiedEvents(intelEventsRes.events);
              } catch (intelErr) {
                handleSyncAuthError(intelErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const [respHealth, respPolicies, respPlans, respHistory] = await Promise.all([
                  trustfabricApi.getResponseHealth(targetUrl, syncToken),
                  trustfabricApi.listResponsePolicies(targetUrl, syncToken),
                  trustfabricApi.listResponsePlans(targetUrl, syncToken, { limit: 50 }),
                  trustfabricApi.listResponseHistory(targetUrl, syncToken, { limit: 50 }),
                ]);
                setResponseHealth(respHealth);
                setResponseMode(respHealth.mode);
                setResponsePolicies(respPolicies.policies);
                setResponsePlans(respPlans.plans);
                setResponseHistory(respHistory.executions);
              } catch (respErr) {
                handleSyncAuthError(respErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const [dScenarios, dStatus, dRuns] = await Promise.all([
                  trustfabricApi.listDemoScenarios(targetUrl, syncToken),
                  trustfabricApi.getDemoStatus(targetUrl, syncToken),
                  trustfabricApi.listDemoRuns(targetUrl, syncToken, 25),
                ]);
                setDemoScenarios(dScenarios.scenarios);
                setDemoStatus(dStatus);
                setDemoRuns(dRuns.runs);
                if (dStatus.active_run) {
                  setActiveDemoRun(dStatus.active_run);
                }
              } catch (demoErr) {
                handleSyncAuthError(demoErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const [valSummary, valRunsRes] = await Promise.all([
                  trustfabricApi.getValidationSummary(targetUrl, syncToken),
                  trustfabricApi.listValidationRuns(targetUrl, syncToken, { limit: 25 }),
                ]);
                setValidationSummary(valSummary);
                setValidationRuns(valRunsRes.runs);
                setActiveValidationRun((prev) => {
                  if (prev && valRunsRes.runs.some((r) => r.run_id === prev.run_id)) {
                    return valRunsRes.runs.find((r) => r.run_id === prev.run_id) ?? prev;
                  }
                  return valSummary.latest_run ?? valRunsRes.runs[0] ?? null;
                });
              } catch (valErr) {
                handleSyncAuthError(valErr);
              }
            }

            if (!authRejectedDuringSync) {
              try {
                const swallowNonAuth = (err: unknown) => {
                  if (err instanceof ApiError && err.status === 401) throw err;
                  return null;
                };
                const [memRes, ragRes, toolsRes] = await Promise.all([
                  trustfabricApi
                    .listAgentRuntimeMemories(targetUrl, syncToken, { limit: 5 })
                    .catch(swallowNonAuth),
                  trustfabricApi.getRagStatus(targetUrl, syncToken).catch(swallowNonAuth),
                  trustfabricApi.getAgentRuntimeTools(targetUrl, syncToken).catch(swallowNonAuth),
                ]);
                setPhaseCPosture({
                  memoryDiag: memRes?.diagnostics ?? null,
                  ragStatus: ragRes?.status ?? null,
                  toolsTotal: toolsRes?.total ?? 0,
                });
              } catch (phaseCErr) {
                handleSyncAuthError(phaseCErr);
                setPhaseCPosture(null);
              }
            }
          } catch (pnErr) {
            if (!handleSyncAuthError(pnErr)) {
              console.warn('PHANTOMNET admin sync notice:', pnErr);
            }
          }
        } else if (!syncToken) {
          setProofLoopStats(null);
          setOracleStats(null);
          setPhaseCPosture(null);
          setBehavioralOverview(null);
          setIntelligenceOverview(null);
          setUnifiedEvents([]);
          setResponseHealth(null);
          setResponseMode('MONITOR');
          setResponsePolicies([]);
          setResponsePlans([]);
          setResponseHistory([]);
          setDemoStatus(null);
          setDemoRuns([]);
          setActiveDemoRun(null);
          setValidationSummary(null);
          setValidationRuns([]);
          setActiveValidationRun(null);
        }

        const mergedRes: EnterpriseResource[] = [
          ...mappedRes,
          ...currentPhantomDecoys
            .filter((d) => d.status === 'ACTIVE')
            .map(mapDecoyToEnterpriseResource),
        ];

        const fallbackDeniedThreats: ThreatConstellationNode[] = eventsRes
          .filter((e) => e.decision === 'DENY')
          .slice(0, 6)
          .map((e, idx) => ({
            id: `thr-${e.id}`,
            title: e.risk_signal || `Denied ${e.action} on ${e.source_resource}`,
            severity: e.classification === 'CONFIDENTIAL' ? 'critical' : 'high',
            category:
              e.action === 'export' ? 'exfiltration' : 'privilege-escalation',
            agentId: e.agent_id ?? 'UNKNOWN',
            agentName: e.agent_name,
            targetResource: e.source_resource,
            vectorSummary: `${e.agent_name} attempted ${e.action} on ${e.source_resource}${
              e.destination ? ` -> ${e.destination}` : ''
            }. Policy: ${e.policy_result}.`,
            indicators: [
              `Classification: ${e.classification}`,
              `Policy: ${e.policy_result}`,
              e.risk_signal || 'Zero-trust gateway denial',
            ],
            contained: true,
            detectedAt: formatUtcTime(e.created_at).slice(11, 19),
            x: 25 + ((idx * 17) % 55),
            y: 30 + ((idx * 19) % 45),
            relatedIds: [],
          }));

        const mappedThreats: ThreatConstellationNode[] = effectiveAdminToken
          ? currentPhantomIncidents
              .slice(0, 10)
              .map((inc, idx) =>
                mapPhantomIncidentToThreatNode(inc, idx, currentPhantomIncidents)
              )
          : fallbackDeniedThreats;

        setRawAgents(agentsRes);
        setDataSummary(resourcesSummaryRes);
        setRawResources(resourcesSummaryRes.resources);
        setRawAuditRecords(auditRes);
        setResources(mergedRes);
        setAgents(mappedAgents);
        setDataFlows(mappedFlows);
        setPolicies(mappedPolicies);
        setEvidence(mappedEvidence);
        setThreats(mappedThreats);
        setLastSyncedAt(new Date().toISOString());

        // Stage 3A: Direct browser catalog/evidence writes to authoritative Firestore
        // collections are disabled. Server routes handle validated operator persistence.
      } catch (err) {
        setBackendStatus('offline');
        setSyncError(
          err instanceof Error
            ? `Security Gateway unreachable (${err.message}).`
            : 'Security Gateway unreachable.'
        );
      } finally {
        setSyncLoading(false);
      }
    },
    [
      config.apiBaseUrl,
      config.backendMode,
      effectiveAdminToken,
      firebaseUser,
      operatorRole,
      selectedIncidentId,
      recoverRejectedAuth,
    ]
  );

  const clearPrivilegedRuntimeState = useCallback(() => {
    setEvidence([]);
    setDataFlows([]);
    setPolicies([]);
    setThreats([]);
    setPhantomDecoys([]);
    setPhantomThreatEvents([]);
    setPhantomIncidents([]);
    setPhantomAlerts([]);
    setPhantomAnalytics(null);
    setPhantomScoringConfig(null);
    setPhantomContainmentPolicy(null);
    setSelectedIncidentId(null);
    setSelectedIncidentDetail(null);
    setProofLoopStats(null);
    setOracleStats(null);
    setAttackScenarios(FALLBACK_ATTACK_SCENARIOS);
    setAttackRuns([]);
    setActiveAttackRun(null);
    setAttackStageIndex(-1);
    setAttackRunning(false);
    setAttackError(null);
    setBehavioralOverview(null);
    setLatestBehavioralAnalysis(null);
    setBehavioralBusy(false);
    setBehavioralError(null);
    setIntelligenceOverview(null);
    setUnifiedEvents([]);
    setRawAuditRecords([]);
    setSelectedConnection(null);
    setSelectedThreatBeacon(null);
    setResponseHealth(null);
    setResponseMode('MONITOR');
    setResponsePolicies([]);
    setResponsePlans([]);
    setResponseHistory([]);
    setResponseBusy(false);
    setResponseError(null);
    setDemoStatus(null);
    setActiveDemoRun(null);
    setDemoRuns([]);
    setDemoBusy(false);
    setDemoError(null);
    setDemoLastResetResult(null);
    setValidationSummary(null);
    setValidationRuns([]);
    setActiveValidationRun(null);
    setValidationBusy(false);
    setValidationError(null);
    setRealtimeEvents([]);
    setRuntimeAgents([]);
    setRuntimeTasks([]);
    setRuntimeQueue(null);
    setRuntimeMessages([]);
    setAutonomousStatus(null);
    setAutonomousBusy(false);
    setAutonomousError(null);
    setLiveDefenses(null);
    setLiveDefenseBusy(null);
    setLiveDefenseError(null);
    setLastDefenseProbeResult(null);
    setCommandCenterTelemetry(null);
    setLastRuntimeUpdatedAt(null);
    setWsDetail(null);
    setWsStatus('DISCONNECTED');
  }, []);

  const refreshRuntimeSnapshot = useCallback(async () => {
    if (!backendConnected || !effectiveAdminToken) return;
    let runtimeToken: string | null = effectiveAdminToken;
    if (isTokenExpiredOrNearExpiry(runtimeToken, 20)) {
      runtimeToken = await recoverRejectedAuth(runtimeToken);
      if (!runtimeToken) return;
    }

    const swallowNonAuth = (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) throw err;
      return null;
    };

    try {
      const [
        telemetryRes,
        agentsRtRes,
        tasksRtRes,
        queueRtRes,
        messagesRtRes,
        eventsRtRes,
        autonomousRes,
        liveDefensesRes,
      ] = await Promise.all([
        trustfabricApi
          .getCommandCenterTelemetry(config.apiBaseUrl, runtimeToken)
          .catch(swallowNonAuth),
        trustfabricApi
          .listAgentRuntimeAgents(config.apiBaseUrl, runtimeToken)
          .catch(swallowNonAuth),
        trustfabricApi
          .listAgentRuntimeTasks(config.apiBaseUrl, runtimeToken, { limit: 20 })
          .catch(swallowNonAuth),
        trustfabricApi
          .getAgentRuntimeQueue(config.apiBaseUrl, runtimeToken)
          .catch(swallowNonAuth),
        trustfabricApi
          .listAgentRuntimeMessages(config.apiBaseUrl, runtimeToken, { limit: 50 })
          .catch(swallowNonAuth),
        trustfabricApi
          .listAgentRuntimeEvents(config.apiBaseUrl, runtimeToken, { limit: 60 })
          .catch(swallowNonAuth),
        trustfabricApi
          .getAutonomousRuntimeStatus(config.apiBaseUrl, runtimeToken)
          .catch(swallowNonAuth),
        trustfabricApi
          .getLiveDefenses(config.apiBaseUrl, runtimeToken)
          .catch(swallowNonAuth),
      ]);
      if (telemetryRes) setCommandCenterTelemetry(telemetryRes);
      if (agentsRtRes) setRuntimeAgents(agentsRtRes.agents);
      if (tasksRtRes) setRuntimeTasks(tasksRtRes.tasks);
      if (queueRtRes) setRuntimeQueue(queueRtRes.queue);
      if (messagesRtRes) setRuntimeMessages(messagesRtRes.messages);
      if (autonomousRes) setAutonomousStatus(autonomousRes.autonomous);
      if (liveDefensesRes) setLiveDefenses(liveDefensesRes);
      if (eventsRtRes) {
        setRealtimeEvents((prev) => {
          const merged = new Map<string, AgentRealtimeEventOut>();
          for (const ev of prev) merged.set(ev.eventId, ev);
          for (const ev of eventsRtRes.events) merged.set(ev.eventId, ev);
          return Array.from(merged.values())
            .sort((a, b) => b.sequence - a.sequence)
            .slice(0, 150);
        });
      }
      setLastRuntimeUpdatedAt(new Date().toISOString());
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        void recoverRejectedAuth(runtimeToken);
      }
    }
  }, [backendConnected, effectiveAdminToken, config.apiBaseUrl, recoverRejectedAuth]);

  const handleControlAutonomousRuntime = useCallback(
    async (action: 'START' | 'PAUSE' | 'RUN_NOW', agentId?: AgentRuntimeIdOut) => {
      if (!backendConnected || !effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setAutonomousBusy(true);
      setAutonomousError(null);
      try {
        const res = await trustfabricApi.controlAutonomousRuntime(
          config.apiBaseUrl,
          { action, ...(agentId ? { agent_id: agentId } : {}) },
          effectiveAdminToken
        );
        if (res.autonomous) setAutonomousStatus(res.autonomous);
        if (res.task) {
          setRuntimeTasks((prev) => [
            res.task!,
            ...prev.filter((t) => t.taskId !== res.task!.taskId),
          ]);
        }
        await refreshRuntimeSnapshot();
      } catch (err: unknown) {
        setAutonomousError(
          err instanceof Error ? err.message : 'Failed to update autonomous agent runtime.'
        );
      } finally {
        setAutonomousBusy(false);
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, refreshRuntimeSnapshot]
  );

  const handleRunLiveDefenseProbe = useCallback(
    async (probeType: LiveDefenseProbeTypeOut) => {
      if (!backendConnected || !effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setLiveDefenseBusy(probeType);
      setLiveDefenseError(null);
      try {
        const res = await trustfabricApi.runLiveDefenseProbe(
          config.apiBaseUrl,
          probeType,
          effectiveAdminToken
        );
        setLastDefenseProbeResult(res);
        setLiveDefenses(res.snapshot);
        await refreshRuntimeSnapshot();
      } catch (err: unknown) {
        setLiveDefenseError(
          err instanceof Error ? err.message : 'Live security defense verification failed.'
        );
      } finally {
        setLiveDefenseBusy(null);
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, refreshRuntimeSnapshot]
  );

  useEffect(() => {
    void testFirestoreConnection().then(setFirestoreConnected);
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (user) => {
      const generation = ++authGenerationRef.current;
      setAuthError(null);
      setVerificationNotice(null);
      if (!user) {
        setFirebaseUser(null);
        setFirebaseEmailVerified(false);
        setFirebaseIdToken(null);
        setOperatorRole(null);
        setRbacRole(null);
        setIsReadOnlyOperator(false);
        setMfaStatus(null);
        clearPrivilegedRuntimeState();
        return;
      }

      // Immediately clear previous user's privileged views before hydrating the new identity
      clearPrivilegedRuntimeState();
      setFirebaseUser(user);
      setFirebaseEmailVerified(Boolean(user.emailVerified));
      try {
        const idToken = await user.getIdToken();
        if (authGenerationRef.current !== generation) return;
        setFirebaseIdToken(idToken);

        const me = await trustfabricApi.getCurrentUser(config.apiBaseUrl, idToken);
        if (authGenerationRef.current !== generation) return;
        const verifiedRbacRole = me.rbac_role ?? 'VIEWER';
        setOperatorRole(me.role);
        setRbacRole(verifiedRbacRole);
        setIsReadOnlyOperator(Boolean(me.read_only));
        setMfaStatus(me.mfa_status ?? null);

        const fsOk = await testFirestoreConnection();
        if (authGenerationRef.current !== generation) return;
        setFirestoreConnected(fsOk);

        // Firestore rules enforce isEmailVerified() on /users/{uid} and /system_config/*;
        // defer Firestore profile/config sync until the Email/Password account is verified.
        if (user.emailVerified) {
          await upsertOperatorProfile(user, verifiedRbacRole);
          if (authGenerationRef.current !== generation) return;

          const loaded = await loadFirestoreConfigAndCounts(user);
          if (authGenerationRef.current !== generation) return;
          if (loaded.configDoc) {
            setConfig((prev) => ({
              ...prev,
              ...loaded.configDoc,
            }));
          }

          if (verifiedRbacRole === 'SUPER_ADMIN') {
            void trustfabricApi
              .rehydrateSystem(config.apiBaseUrl, idToken)
              .catch((rehydrateErr) => {
                console.warn('Controlled Firestore recovery notice:', rehydrateErr);
              });
          }
        }
      } catch (err) {
        if (authGenerationRef.current !== generation) return;
        setAuthError(
          err instanceof Error
            ? err.message
            : 'Unable to verify Firebase operator session.'
        );
      }
    });

    const unsubscribeToken = onIdTokenChanged(auth, async (user) => {
      const activeGen = authGenerationRef.current;
      if (!user) {
        trustfabricApi.clearClientCache();
        setFirebaseIdToken(null);
        return;
      }
      try {
        const latestToken = await user.getIdToken();
        if (authGenerationRef.current !== activeGen) return;
        setFirebaseIdToken((prev) => {
          if (prev !== latestToken) {
            trustfabricApi.clearClientCache();
          }
          return prev === latestToken ? prev : latestToken;
        });
      } catch {
        // Keep auth state handler authoritative on errors
      }
    });

    return () => {
      authGenerationRef.current += 1;
      unsubscribe();
      unsubscribeToken();
    };
  }, [config.apiBaseUrl, clearPrivilegedRuntimeState]);

  useEffect(() => {
    updateBootScreen('Connecting to security gateway...', 0.78);
    const maxBootTimer = window.setTimeout(() => {
      dismissBootScreen();
    }, 2200);
    return () => window.clearTimeout(maxBootTimer);
  }, []);

  useEffect(() => {
    if (backendStatus === 'connecting') return;
    updateBootScreen('Rendering 3D security workspace...', 0.94);
    const rafId = window.requestAnimationFrame(() => {
      dismissBootScreen();
    });
    return () => window.cancelAnimationFrame(rafId);
  }, [backendStatus]);

  useEffect(() => {
    syncFromBackend();
  }, [syncFromBackend]);

  // Phase D: Shared authenticated WebSocket stream + catch-up snapshot
  useEffect(() => {
    if (!backendConnected || !effectiveAdminToken) {
      if (sharedWsClientRef.current) {
        sharedWsClientRef.current.disconnect();
        sharedWsClientRef.current = null;
      }
      setWsStatus('DISCONNECTED');
      setWsDetail(null);
      return;
    }

    void refreshRuntimeSnapshot();

    let progressRefreshTimer: number | null = null;
    const scheduleRuntimeRefresh = (delayMs = 300) => {
      if (progressRefreshTimer !== null) return;
      progressRefreshTimer = window.setTimeout(() => {
        progressRefreshTimer = null;
        void refreshRuntimeSnapshot();
      }, delayMs);
    };

    const client = new AgentRealtimeClient(config.apiBaseUrl, effectiveAdminToken, {
      onStatusChange: (status, detail) => {
        setWsStatus(status);
        setWsDetail(detail ?? null);
        if (status === 'AUTH_ERROR') {
          void recoverRejectedAuth(effectiveAdminToken);
        }
      },
      onSnapshot: (snapshot) => {
        if (snapshot.agents) setRuntimeAgents(snapshot.agents);
        if (snapshot.queue) setRuntimeQueue(snapshot.queue);
        setLastRuntimeUpdatedAt(new Date().toISOString());
      },
      onEvent: (event) => {
        setRealtimeEvents((prev) => {
          if (prev.some((e) => e.eventId === event.eventId)) return prev;
          return [event, ...prev].slice(0, 150);
        });
        setLastRuntimeUpdatedAt(event.timestamp || new Date().toISOString());

        if (
          event.agentId &&
          (event.eventType === 'agent.online' ||
            event.eventType === 'agent.offline' ||
            event.eventType === 'agent.status_changed')
        ) {
          const nextPresence =
            typeof event.payload.status === 'string'
              ? (event.payload.status as AgentPresenceStatusOut)
              : undefined;
          const nextSummary =
            typeof event.payload.currentActivitySummary === 'string'
              ? event.payload.currentActivitySummary
              : typeof event.payload.reason === 'string'
              ? event.payload.reason
              : undefined;
          if (nextPresence) {
            setRuntimeAgents((prev) =>
              prev.map((a) =>
                a.agentId === event.agentId
                  ? {
                      ...a,
                      presenceStatus: nextPresence,
                      currentActivitySummary: nextSummary ?? a.currentActivitySummary,
                    }
                  : a
              )
            );
          }
        }

        if (
          event.eventType === 'task.completed' ||
          event.eventType === 'task.failed' ||
          event.eventType === 'task.cancelled' ||
          event.eventType === 'task.started' ||
          event.eventType === 'coordinator.assignment.created' ||
          event.eventType === 'coordinator.result.received' ||
          event.eventType === 'agent.message.received' ||
          event.eventType === 'agent.message.rejected' ||
          event.eventType === 'agent.memory.updated' ||
          event.eventType === 'rag.document.updated' ||
          event.eventType === 'security.event' ||
          event.eventType.startsWith('demo.phase_d')
        ) {
          // Coalesce bursty terminal/coordinator transitions instead of triggering parallel GET storms
          scheduleRuntimeRefresh(120);
        } else if (
          event.eventType === 'task.progress' ||
          event.eventType === 'task.queued'
        ) {
          scheduleRuntimeRefresh(320);
        }
      },
      onError: (_code, message) => {
        setWsDetail(message);
      },
    });

    sharedWsClientRef.current = client;
    client.connect();

    return () => {
      if (progressRefreshTimer !== null) {
        window.clearTimeout(progressRefreshTimer);
      }
      client.disconnect();
      if (sharedWsClientRef.current === client) {
        sharedWsClientRef.current = null;
      }
    };
  }, [backendConnected, effectiveAdminToken, config.apiBaseUrl, refreshRuntimeSnapshot, recoverRejectedAuth]);

  // Authenticated polling: 12s fallback when WebSocket is not CONNECTED, 30s slow reconcile when WS is LIVE
  useEffect(() => {
    if (!backendConnected || !effectiveAdminToken || wsStatus === 'AUTH_ERROR') return;
    const pollMs = wsStatus === 'CONNECTED' ? 30000 : 12000;
    const interval = window.setInterval(() => {
      void syncFromBackend();
      if (wsStatus !== 'CONNECTED') {
        void refreshRuntimeSnapshot();
      }
    }, pollMs);
    return () => window.clearInterval(interval);
  }, [backendConnected, effectiveAdminToken, wsStatus, syncFromBackend, refreshRuntimeSnapshot]);

  const handleSelectPhantomIncidentId = useCallback(
    (incidentId: string) => {
      setSelectedIncidentId(incidentId);
      if (backendConnected && effectiveAdminToken && incidentId.startsWith('INC-')) {
        void trustfabricApi
          .getPhantomIncidentDetail(config.apiBaseUrl, incidentId, effectiveAdminToken)
          .then(setSelectedIncidentDetail)
          .catch(() => {
            // Keep existing detail on transient fetch error
          });
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl]
  );

  const handleSignInOperator = useCallback(() => {
    setAuthError(null);
    setShowOperatorAuthModal(true);
  }, []);

  const handleEmailSignInOperator = useCallback(async (email: string, password: string) => {
    setAuthError(null);
    setVerificationNotice(null);
    await signInWithEmailOperator(email, password);
  }, []);

  const handleEmailRegisterOperator = useCallback(
    async (email: string, password: string, displayName?: string) => {
      setAuthError(null);
      await registerWithEmailOperator(email, password, displayName);
      setVerificationNotice(
        'Account created. Check your inbox for the Firebase verification link, then click Refresh.'
      );
    },
    []
  );

  const handleGoogleSignInOperator = useCallback(async () => {
    setAuthError(null);
    setVerificationNotice(null);
    await signInWithGoogleOperator();
  }, []);

  const handlePasswordResetOperator = useCallback(async (email: string) => {
    await sendOperatorPasswordReset(email);
  }, []);

  const handleSendEmailVerification = useCallback(async () => {
    setAuthError(null);
    setVerificationBusy(true);
    try {
      await sendOperatorEmailVerification();
      setVerificationNotice(
        'Verification email sent. Open the link in your inbox, then click Refresh Session.'
      );
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : 'Unable to send verification email.'
      );
    } finally {
      setVerificationBusy(false);
    }
  }, []);

  const handleRefreshOperatorSession = useCallback(async () => {
    setAuthError(null);
    setVerificationBusy(true);
    try {
      const refreshed = await reloadOperatorVerification();
      if (!refreshed.user || !refreshed.idToken) {
        setVerificationNotice('No active operator session to refresh.');
        return;
      }
      setFirebaseUser(refreshed.user);
      setFirebaseEmailVerified(refreshed.emailVerified);
      setFirebaseIdToken(refreshed.idToken);

      const me = await trustfabricApi.getCurrentUser(config.apiBaseUrl, refreshed.idToken);
      const verifiedRbacRole = me.rbac_role ?? 'VIEWER';
      setOperatorRole(me.role);
      setRbacRole(verifiedRbacRole);
      setIsReadOnlyOperator(Boolean(me.read_only));
      setMfaStatus(me.mfa_status ?? null);

      if (refreshed.emailVerified) {
        setVerificationNotice('Email verified. Operator profile and permissions refreshed.');
        await upsertOperatorProfile(refreshed.user, verifiedRbacRole);
        const loaded = await loadFirestoreConfigAndCounts(refreshed.user);
        if (loaded.configDoc) {
          setConfig((prev) => ({
            ...prev,
            ...loaded.configDoc,
          }));
        }
        if (verifiedRbacRole === 'SUPER_ADMIN') {
          void trustfabricApi
            .rehydrateSystem(config.apiBaseUrl, refreshed.idToken)
            .catch((rehydrateErr) => {
              console.warn('Controlled Firestore recovery notice:', rehydrateErr);
            });
        }
      } else {
        setVerificationNotice(
          'Email is still marked unverified by Firebase. Click the verification link in your inbox first, then try Refresh again.'
        );
      }
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : 'Unable to refresh verification status.'
      );
    } finally {
      setVerificationBusy(false);
    }
  }, [config.apiBaseUrl]);

  const handleSignOutOperator = useCallback(async () => {
    setAuthError(null);
    setVerificationNotice(null);
    trustfabricApi.clearClientCache();
    authGenerationRef.current += 1;
    const tokenToRevoke = adminToken;
    setAdminToken(null);
    setFirebaseUser(null);
    setFirebaseEmailVerified(false);
    setFirebaseIdToken(null);
    setOperatorRole(null);
    setRbacRole(null);
    setIsReadOnlyOperator(false);
    setMfaStatus(null);
    clearPrivilegedRuntimeState();
    try {
      if (tokenToRevoke) {
        await trustfabricApi
          .logoutAdminSession(config.apiBaseUrl, tokenToRevoke)
          .catch(() => undefined);
      }
      await signOutOperator();
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : 'Sign-Out failed.'
      );
    }
  }, [adminToken, config.apiBaseUrl, clearPrivilegedRuntimeState]);

  const handleLogoutAdmin = useCallback(() => {
    trustfabricApi.clearClientCache();
    const tokenToRevoke = adminToken;
    setAdminToken(null);
    if (!hasPrivilegedReadAccess) {
      clearPrivilegedRuntimeState();
    }
    if (tokenToRevoke) {
      void trustfabricApi
        .logoutAdminSession(config.apiBaseUrl, tokenToRevoke)
        .catch(() => undefined);
    }
  }, [adminToken, config.apiBaseUrl, hasPrivilegedReadAccess, clearPrivilegedRuntimeState]);

  const handleSaveSystemConfig = useCallback(
    async (next: SystemConfigState) => {
      setConfig(next);
      if (firebaseUser && operatorRole === 'admin') {
        await persistSystemConfigToFirestore(firebaseUser, next);
      }
    },
    [firebaseUser, operatorRole]
  );

  const handleAuthenticateAdmin = useCallback(
    async (key: string) => {
      const session = await trustfabricApi.createAdminSession(config.apiBaseUrl, key);
      trustfabricApi.clearClientCache();
      setAdminToken(session.token);
      if (session.rbac_role) {
        setRbacRole(session.rbac_role);
      }
    },
    [config.apiBaseUrl]
  );

  const handleToggleLayer = useCallback((key: keyof NexusLayerState) => {
    setLayers((prev) => ({ ...prev, [key]: !prev[key] }));
  }, []);

  const handleSelectAgent = useCallback((id: string | null) => {
    setSelectedAgentId(id);
    if (id) {
      setSelectedResourceId(null);
      setSelectedConnection(null);
      setSelectedThreatBeacon(null);
    }
  }, []);

  const handleSelectResource = useCallback((id: string | null) => {
    setSelectedResourceId(id);
    if (id) {
      setSelectedAgentId(null);
      setSelectedConnection(null);
      setSelectedThreatBeacon(null);
    }
  }, []);

  const handleSelectConnection = useCallback((conn: UniverseConnectionModel | null) => {
    setSelectedConnection(conn);
    if (conn) {
      setSelectedAgentId(null);
      setSelectedResourceId(null);
      setSelectedThreatBeacon(null);
    }
  }, []);

  const handleSelectThreatIndicator = useCallback((beacon: UniverseThreatBeaconModel | null) => {
    setSelectedThreatBeacon(beacon);
    if (beacon) {
      setSelectedAgentId(null);
      setSelectedResourceId(null);
      setSelectedConnection(null);
    }
  }, []);

  const handleReturnToUniverse = useCallback(() => {
    setSelectedAgentId(null);
    setSelectedResourceId(null);
    setSelectedConnection(null);
    setSelectedThreatBeacon(null);
    setCameraPreset('orbital');
  }, []);

  useEffect(() => {
    if (prevModuleRef.current !== activeModule && moduleNavStartRef.current !== null) {
      frontendPerfMonitor.recordModuleNavigation(
        prevModuleRef.current,
        activeModule,
        performance.now() - moduleNavStartRef.current
      );
      moduleNavStartRef.current = null;
    }
    prevModuleRef.current = activeModule;
  }, [activeModule]);

  const handleSelectModule = useCallback((mod: ModuleId) => {
    if (mod !== prevModuleRef.current) {
      moduleNavStartRef.current = performance.now();
    }
    setActiveModule(mod);
    setZenMode(false);
    if (mod !== 'simulation') {
      setSimRunning(false);
      setSimStepIndex(-1);
      setAttackRunning(false);
    }
  }, []);

  const handleQuarantineAgent = useCallback(
    async (agentId: string) => {
      if (!backendConnected) {
        setSyncError('Security Gateway is offline. Quarantine requires live gateway.');
        return;
      }
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      try {
        await trustfabricApi.updateAgent(
          config.apiBaseUrl,
          agentId,
          { status: 'SUSPENDED' },
          effectiveAdminToken
        );
        await syncFromBackend();
      } catch (err) {
        setSyncError(err instanceof Error ? err.message : 'Failed to suspend agent.');
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleRestoreAgent = useCallback(
    async (agentId: string) => {
      if (!backendConnected) {
        setSyncError('Security Gateway is offline. Restoration requires live gateway.');
        return;
      }
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      try {
        await trustfabricApi.updateAgent(
          config.apiBaseUrl,
          agentId,
          { status: 'ACTIVE' },
          effectiveAdminToken
        );
        await syncFromBackend();
      } catch (err) {
        setSyncError(err instanceof Error ? err.message : 'Failed to activate agent.');
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleContainThreat = useCallback(
    (threatId: string) => {
      const thr = threats.find((t) => t.id === threatId);
      setThreats((prev) =>
        prev.map((t) => (t.id === threatId ? { ...t, contained: true } : t))
      );
      if (thr) {
        handleQuarantineAgent(thr.agentId);
      }
    },
    [threats, handleQuarantineAgent]
  );

  const handleDeployDecoy = useCallback(
    async (payload?: DecoyCreateRequest) => {
      if (!backendConnected) {
        setSyncError(
          'Security Gateway is offline (read-only mode). Decoy deployment requires a live, authenticated backend.'
        );
        return;
      }
      if (!payload) {
        setSyncError('Decoy deployment payload is required.');
        return;
      }
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.createPhantomDecoy(
        config.apiBaseUrl,
        payload,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleToggleDecoyStatus = useCallback(
    async (decoy: DecoyResourceOut) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.updatePhantomDecoy(
        config.apiBaseUrl,
        decoy.decoy_id,
        { status: decoy.status === 'ACTIVE' ? 'INACTIVE' : 'ACTIVE' },
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleUpdatePhantomIncident = useCallback(
    async (
      incidentId: string,
      patch: { status?: IncidentStatusType; assigned_to?: string; resolution_notes?: string }
    ) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.updatePhantomIncident(
        config.apiBaseUrl,
        incidentId,
        patch,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleContainPhantomIncident = useCallback(
    async (
      incidentId: string,
      payload: { reason: string; revoke_credentials: boolean }
    ) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.containPhantomIncident(
        config.apiBaseUrl,
        incidentId,
        payload,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleReleasePhantomIncident = useCallback(
    async (
      incidentId: string,
      payload: { reason: string; resolve_incident: boolean }
    ) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.releasePhantomIncident(
        config.apiBaseUrl,
        incidentId,
        payload,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleAcknowledgePhantomAlert = useCallback(
    async (alertId: string) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.acknowledgePhantomAlert(
        config.apiBaseUrl,
        alertId,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleUpdatePhantomScoringConfig = useCallback(
    async (patch: {
      window_minutes?: number;
      decay_half_life_minutes?: number;
      frequency_threshold_per_minute?: number;
    }) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.updatePhantomScoringConfig(
        config.apiBaseUrl,
        patch,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  const handleUpdatePhantomContainmentPolicy = useCallback(
    async (patch: {
      auto_contain_on_decoy?: boolean;
      auto_contain_on_bypass?: boolean;
      auto_contain_critical_threshold?: number | null;
    }) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      await trustfabricApi.updatePhantomContainmentPolicy(
        config.apiBaseUrl,
        patch,
        effectiveAdminToken
      );
      await syncFromBackend();
    },
    [effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  // Kinetic Attack Simulation Runner (Live Node.js Security Gateway — fails closed if offline)
  const handleRunSimulation = useCallback(async () => {
    setSimError(null);
    setSelectedAgentId(null);
    setSelectedResourceId(null);

    if (!backendConnected) {
      setSimError(
        'Security Gateway is offline. Live verification requires an active backend connection.'
      );
      return;
    }

    if (simScenarioId === 'phantom-scenario-8-investigate') {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setSimRunning(true);
      setSimStepIndex(0);
      try {
        let incidentsPage = await trustfabricApi.listPhantomIncidents(
          config.apiBaseUrl,
          effectiveAdminToken,
          20
        );
        if (incidentsPage.items.length === 0) {
          await trustfabricApi.simulateGateway(
            config.apiBaseUrl,
            { scenario_id: 'phantom-scenario-1-decoy' },
            effectiveAdminToken,
            operatorRole === 'admin' ? firebaseIdToken : null
          );
          incidentsPage = await trustfabricApi.listPhantomIncidents(
            config.apiBaseUrl,
            effectiveAdminToken,
            20
          );
        }
        const targetInc =
          incidentsPage.items.find(
            (i) => i.status !== 'RESOLVED' && i.status !== 'FALSE_POSITIVE'
          ) ?? incidentsPage.items[0];
        if (!targetInc) {
          throw new Error('No PHANTOMNET incident available for Scenario 8.');
        }

        await trustfabricApi.updatePhantomIncident(
          config.apiBaseUrl,
          targetInc.incident_id,
          {
            status: 'INVESTIGATING',
            assigned_to: firebaseUser?.email || 'security-admin',
            resolution_notes:
              'Scenario 8: Administrator opened investigation and reviewed score breakdown.',
          },
          effectiveAdminToken
        );

        const alertsPage = await trustfabricApi.listPhantomAlerts(
          config.apiBaseUrl,
          effectiveAdminToken,
          20
        );
        const targetAlert =
          alertsPage.items.find(
            (a) => a.incident_id === targetInc.incident_id && !a.acknowledged
          ) ?? alertsPage.items.find((a) => !a.acknowledged);

        if (targetAlert) {
          await trustfabricApi.acknowledgePhantomAlert(
            config.apiBaseUrl,
            targetAlert.alert_id,
            effectiveAdminToken
          );
        }

        if (targetInc.containment_status === 'CONTAINED') {
          await trustfabricApi.releasePhantomIncident(
            config.apiBaseUrl,
            targetInc.incident_id,
            {
              reason: 'Scenario 8 controlled release & resolution after triage.',
              resolve_incident: true,
            },
            effectiveAdminToken
          );
        } else {
          await trustfabricApi.updatePhantomIncident(
            config.apiBaseUrl,
            targetInc.incident_id,
            {
              status: 'RESOLVED',
              resolution_notes:
                'Scenario 8: Investigated, alert acknowledged, and resolved cleanly.',
            },
            effectiveAdminToken
          );
        }

        const workflowRes: GatewayEvaluateResponse = {
          request_id: `ADMIN-${targetInc.incident_id}`,
          agent_id: targetInc.agent_id,
          resource: targetInc.incident_type,
          action: 'investigate',
          decision: 'ALLOW',
          reason: `Investigated ${targetInc.incident_id}${
            targetAlert ? `, acknowledged ${targetAlert.alert_id}` : ''
          }, and transitioned incident to RESOLVED.`,
          risk_level: targetInc.severity,
          modules_checked: ['PHANTOMNET', 'AUDIT'],
          module_statuses: {
            PHANTOMNET: 'INCIDENT_RESOLVED',
            PROOFLOOP: 'SEALED',
          },
          policy_triggered: 'PHANTOMNET-ADMIN-WORKFLOW',
          audit_recorded: true,
          audit_record_id: null,
          audit_sha256: 'Recorded in SHA-256 Audit Ledger',
          steps: [
            {
              phase: 'request',
              label: 'Incident Triage Opened',
              detail: `Assigned ${targetInc.incident_id} (${targetInc.agent_id}) -> INVESTIGATING.`,
              passed: true,
              duration_ms: 3,
            },
            {
              phase: 'identity',
              label: 'Alert Acknowledged',
              detail: targetAlert
                ? `Acknowledged ${targetAlert.alert_id} (${targetAlert.alert_type}).`
                : 'No pending unacknowledged alerts; queue verified clean.',
              passed: true,
              duration_ms: 2,
            },
            {
              phase: 'decision',
              label: 'Incident Resolved & Audited',
              detail:
                targetInc.containment_status === 'CONTAINED'
                  ? 'Released containment & restored agent to ACTIVE; incident RESOLVED.'
                  : 'Marked incident RESOLVED with non-deletable historical evidence preserved.',
              passed: true,
              duration_ms: 3,
            },
          ],
          timestamp: new Date().toISOString(),
        };
        setLastGatewayResponse(workflowRes);
        await syncFromBackend();
      } catch (err) {
        setSimRunning(false);
        setSimStepIndex(-1);
        setSimError(err instanceof Error ? err.message : 'Scenario 8 workflow failed.');
      }
      return;
    }

    if (!effectiveAdminToken) {
      setShowAdminModal(true);
      setSimError('Administrator authentication required to run live gateway simulations.');
      return;
    }

    setSimRunning(true);
    setSimStepIndex(0);
    try {
      const res = await trustfabricApi.simulateGateway(
        config.apiBaseUrl,
        { scenario_id: simScenarioId },
        effectiveAdminToken,
        operatorRole === 'admin' ? firebaseIdToken : null
      );
      setLastGatewayResponse(res);
      const agentObj = agents.find((a) => a.id === res.agent_id);
      setProofTraces((prev) => [
        mapGatewayResponseToTrace(res, agentObj?.name ?? res.agent_id),
        ...prev,
      ]);
      await syncFromBackend();
    } catch (err) {
      setSimRunning(false);
      setSimStepIndex(-1);
      setSimError(err instanceof Error ? err.message : 'Gateway simulation request failed.');
    }
  }, [
    backendConnected,
    config.apiBaseUrl,
    simScenarioId,
    effectiveAdminToken,
    operatorRole,
    firebaseIdToken,
    agents,
    syncFromBackend,
  ]);

  const handleRunCustomGatewayEvaluate = useCallback(
    async (input: {
      agentId: string;
      credential: string;
      resource: string;
      action: AllowedAction;
      destination: string;
      purpose: string;
    }) => {
      setSimError(null);
      setSelectedAgentId(null);
      setSelectedResourceId(null);
      setSimRunning(true);
      setSimStepIndex(0);
      try {
        const reqId = `REQ-UI-${Date.now().toString(36).toUpperCase()}`;
        const res = await trustfabricApi.evaluateGateway(
          config.apiBaseUrl,
          {
            agent_id: input.agentId,
            resource: input.resource,
            action: input.action,
            purpose: input.purpose,
            request_id: reqId,
            destination: input.destination || null,
          },
          input.credential,
          operatorRole === 'admin' ? firebaseIdToken : null
        );
        setLastGatewayResponse(res);
        const agentObj = agents.find((a) => a.id === res.agent_id);
        setProofTraces((prev) => [
          mapGatewayResponseToTrace(res, agentObj?.name ?? res.agent_id),
          ...prev,
        ]);
        await syncFromBackend();
      } catch (err) {
        setSimRunning(false);
        setSimStepIndex(-1);
        setSimError(err instanceof Error ? err.message : 'Gateway evaluation failed.');
      }
    },
    [
      config.apiBaseUrl,
      agents,
      operatorRole,
      firebaseIdToken,
      syncFromBackend,
    ]
  );

  const handleResetSimulation = useCallback(() => {
    setSimRunning(false);
    setSimStepIndex(-1);
    setLastGatewayResponse(null);
    setSimError(null);
  }, []);

  useEffect(() => {
    if (!simRunning) return;
    const totalSteps = activeScenario.steps.length;
    const timer = window.setInterval(() => {
      setSimStepIndex((prev) => {
        if (prev >= totalSteps - 1) {
          setSimRunning(false);
          return prev;
        }
        return prev + 1;
      });
    }, 650);

    return () => window.clearInterval(timer);
  }, [simRunning, activeScenario]);

  // Stage 4B: Execute one of the 10 real backend attack simulations
  const handleExecuteAttackScenario = useCallback(
    async (options: {
      scenarioId: AttackScenarioId;
      executeControlledContainment?: boolean;
    }) => {
      setAttackError(null);
      setSelectedAgentId(null);
      setSelectedResourceId(null);
      setSimRunning(false);
      setSimStepIndex(-1);

      if (!backendConnected) {
        setAttackError(
          'Security Gateway is offline. Stage 4B simulations execute exclusively against the live backend.'
        );
        return;
      }
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        setAttackError(
          'Sign in with an authorized operator account (SUPER_ADMIN, SECURITY_ADMIN, or SECURITY_ANALYST) to execute attack simulations.'
        );
        return;
      }

      setSelectedAttackScenarioId(options.scenarioId);
      setAttackRunning(true);
      setAttackStageIndex(0);
      try {
        const run = await trustfabricApi.executeAttackSimulation(
          config.apiBaseUrl,
          {
            scenario_id: options.scenarioId,
            execute_controlled_containment: options.executeControlledContainment,
          },
          effectiveAdminToken
        );
        setActiveAttackRun(run);
        setAttackRuns((prev) => [
          run,
          ...prev.filter((r) => r.run_id !== run.run_id),
        ]);
        setAttackStageIndex(0);
        await syncFromBackend();
      } catch (err) {
        setAttackRunning(false);
        setAttackStageIndex(-1);
        setAttackError(
          err instanceof Error
            ? err.message
            : 'Attack simulation execution failed.'
        );
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  // Stage 4B: Safe reset (cleans synthetic state ONLY; preserves all audit/evidence/incidents)
  const handleResetAttackRun = useCallback(
    async (runId: string) => {
      setAttackError(null);
      if (!backendConnected || !effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setAttackResetting(true);
      try {
        const res = await trustfabricApi.resetSimulationRun(
          config.apiBaseUrl,
          runId,
          effectiveAdminToken
        );
        setAttackRuns((prev) =>
          prev.map((r) =>
            r.run_id === runId
              ? {
                  ...r,
                  status: 'RESET',
                  reset_at: res.reset_at,
                  reset_by: res.reset_by,
                  attacker: { ...r.attacker, final_status: 'DEACTIVATED' },
                  containment_outcome: res.synthetic_containment_released
                    ? {
                        ...r.containment_outcome,
                        status: 'RELEASED_ON_RESET',
                        synthetic_agent_contained: false,
                      }
                    : r.containment_outcome,
                }
              : r
          )
        );
        setActiveAttackRun((prev) =>
          prev && prev.run_id === runId
            ? {
                ...prev,
                status: 'RESET',
                reset_at: res.reset_at,
                reset_by: res.reset_by,
                attacker: { ...prev.attacker, final_status: 'DEACTIVATED' },
                containment_outcome: res.synthetic_containment_released
                  ? {
                      ...prev.containment_outcome,
                      status: 'RELEASED_ON_RESET',
                      synthetic_agent_contained: false,
                    }
                  : prev.containment_outcome,
              }
            : prev
        );
        await syncFromBackend();
      } catch (err) {
        setAttackError(
          err instanceof Error ? err.message : 'Safe simulation reset failed.'
        );
      } finally {
        setAttackResetting(false);
      }
    },
    [backendConnected, effectiveAdminToken, config.apiBaseUrl, syncFromBackend]
  );

  // Stage 4B stage playback timer for timeline + 3D beam animation
  useEffect(() => {
    if (!attackRunning || !activeAttackRun) return;
    const totalStages = activeAttackRun.stages.length;
    if (totalStages === 0) {
      setAttackRunning(false);
      return;
    }
    const timer = window.setInterval(() => {
      setAttackStageIndex((prev) => {
        if (prev >= totalStages - 1) {
          setAttackRunning(false);
          return prev;
        }
        return prev + 1;
      });
    }, 480);

    return () => window.clearInterval(timer);
  }, [attackRunning, activeAttackRun]);

  // Unified 3D Three.js active simulation bridge (Stage 4B priority, falls back to legacy sandbox)
  const activeThreeSimulation = useMemo(() => {
    if (activeModule !== 'simulation') return null;

    if (activeAttackRun && attackStageIndex >= 0) {
      const syntheticScenario: SimulationScenario = {
        id: 'unauthorized-db',
        title: activeAttackRun.scenario_title,
        subtitle: `${activeAttackRun.attacker.agent_id} -> ${activeAttackRun.target.resource_code}`,
        agentId: activeAttackRun.attacker.agent_id,
        agentName: activeAttackRun.attacker.agent_name,
        resourceId: activeAttackRun.target.resource_code,
        resourceName: activeAttackRun.target.resource_name,
        actionPayload: `${activeAttackRun.target.action.toUpperCase()} ${activeAttackRun.target.resource_code}`,
        verdict:
          activeAttackRun.authorization_outcome.final_decision === 'ALLOW'
            ? 'authorized'
            : 'blocked',
        reason: activeAttackRun.authorization_outcome.reason,
        policyTriggered:
          activeAttackRun.authorization_outcome.policy_triggered ?? 'TRUSTFABRIC-POLICY',
        evidenceHash:
          activeAttackRun.evidence_refs.audit_record_ids[0] ?? activeAttackRun.run_id,
        steps: activeAttackRun.stages.map((st) => ({
          phase:
            st.module === 'DELEGATE_ZERO'
              ? 'identity'
              : st.module === 'DATASHADOW'
              ? 'policy'
              : st.module === 'ORACLE_ZERO' || st.module === 'PROOFLOOP'
              ? 'evidence'
              : 'decision',
          label: st.label,
          detail: st.detail,
          durationMs: st.duration_ms,
          passed: st.passed_security_control,
        })),
      };

      return {
        scenario: syntheticScenario,
        stepIndex: Math.min(attackStageIndex, Math.max(0, syntheticScenario.steps.length - 1)),
        running: attackRunning,
      };
    }

    if (simStepIndex >= 0) {
      return {
        scenario: activeScenario,
        stepIndex: simStepIndex,
        running: simRunning,
      };
    }

    return null;
  }, [
    activeModule,
    activeAttackRun,
    attackStageIndex,
    attackRunning,
    activeScenario,
    simStepIndex,
    simRunning,
  ]);

  // Stage 4C Behavioral Intelligence Handlers
  const handleRunBehavioralAnalysis = useCallback(
    async (options: {
      agentId?: string | null;
      simulationRunId?: string | null;
      includeAiAdvisory?: boolean;
      includeSynthetic?: boolean;
    }): Promise<BehavioralAnalysisRunOut | null> => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return null;
      }
      setBehavioralBusy(true);
      setBehavioralError(null);
      try {
        const res = await trustfabricApi.analyzeBehavioral(
          config.apiBaseUrl,
          {
            agent_id: options.agentId ?? null,
            simulation_run_id: options.simulationRunId ?? null,
            window_minutes: 60,
            include_synthetic: options.includeSynthetic ?? true,
            include_ai_advisory: options.includeAiAdvisory ?? false,
          },
          effectiveAdminToken
        );
        setLatestBehavioralAnalysis(res);
        const refreshed = await trustfabricApi.getBehavioralOverview(
          config.apiBaseUrl,
          effectiveAdminToken,
          { window_minutes: 60, include_synthetic: true }
        );
        setBehavioralOverview(refreshed);
        return res;
      } catch (err) {
        setBehavioralError(
          err instanceof Error ? err.message : 'Behavioral analysis failed.'
        );
        return null;
      } finally {
        setBehavioralBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken]
  );

  const handleRecalculateBehavioralBaselines = useCallback(
    async (agentId?: string | null) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setBehavioralBusy(true);
      setBehavioralError(null);
      try {
        await trustfabricApi.recalculateBehavioralBaselines(
          config.apiBaseUrl,
          {
            agent_id: agentId ?? null,
            window_minutes: 60,
            include_synthetic: true,
            reason: 'Operator recalculation via Intelligence Analytics console.',
          },
          effectiveAdminToken
        );
        const refreshed = await trustfabricApi.getBehavioralOverview(
          config.apiBaseUrl,
          effectiveAdminToken,
          { window_minutes: 60, include_synthetic: true }
        );
        setBehavioralOverview(refreshed);
      } catch (err) {
        setBehavioralError(
          err instanceof Error ? err.message : 'Baseline recalculation failed.'
        );
      } finally {
        setBehavioralBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken]
  );

  const handleAnalyzeSimulationRun = useCallback(
    async (runId: string): Promise<BehavioralAnalysisRunOut | null> => {
      return handleRunBehavioralAnalysis({
        simulationRunId: runId,
        includeSynthetic: true,
        includeAiAdvisory: false,
      });
    },
    [handleRunBehavioralAnalysis]
  );

  // Stage 5C Intelligence Validation Handlers
  const handleRunValidation = useCallback(
    async (options: {
      scope: ValidationRunScope;
      includeAiAdvisory: boolean;
    }): Promise<ValidationRunRecordOut | null> => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return null;
      }
      setValidationBusy(true);
      setValidationError(null);
      try {
        const record = await trustfabricApi.runValidationSuite(
          config.apiBaseUrl,
          {
            scope: options.scope,
            include_ai_advisory: options.includeAiAdvisory,
          },
          effectiveAdminToken
        );
        setActiveValidationRun(record);
        const [valSummary, valRunsRes] = await Promise.all([
          trustfabricApi.getValidationSummary(config.apiBaseUrl, effectiveAdminToken),
          trustfabricApi.listValidationRuns(config.apiBaseUrl, effectiveAdminToken, { limit: 25 }),
        ]);
        setValidationSummary(valSummary);
        setValidationRuns(valRunsRes.runs);
        await syncFromBackend();
        return record;
      } catch (err) {
        setValidationError(
          err instanceof Error ? err.message : 'Validation suite execution failed.'
        );
        return null;
      } finally {
        setValidationBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  const handleSelectValidationRun = useCallback(
    (runId: string) => {
      const existing = validationRuns.find((r) => r.run_id === runId);
      if (existing) {
        setActiveValidationRun(existing);
        return;
      }
      if (!effectiveAdminToken) return;
      void trustfabricApi
        .getValidationRun(config.apiBaseUrl, runId, effectiveAdminToken)
        .then(setActiveValidationRun)
        .catch(() => undefined);
    },
    [validationRuns, config.apiBaseUrl, effectiveAdminToken]
  );

  const handleDownloadValidationReport = useCallback(
    async (runId: string) => {
      if (!effectiveAdminToken) return;
      try {
        const report = await trustfabricApi.getValidationRunReport(
          config.apiBaseUrl,
          runId,
          effectiveAdminToken
        );
        const blob = new Blob([JSON.stringify(report, null, 2)], {
          type: 'application/json',
        });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = `trustfabric-validation-${runId}.json`;
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        URL.revokeObjectURL(url);
      } catch (err) {
        setValidationError(
          err instanceof Error ? err.message : 'Failed to download validation report.'
        );
      }
    },
    [config.apiBaseUrl, effectiveAdminToken]
  );

  // Stage 4E Automated Response Orchestration Handlers
  const handleUpdateResponseMode = useCallback(
    async (nextMode: ResponseMode, reason: string) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setResponseBusy(true);
      setResponseError(null);
      try {
        await trustfabricApi.updateResponseMode(
          config.apiBaseUrl,
          { mode: nextMode, reason },
          effectiveAdminToken
        );
        setResponseMode(nextMode);
        await syncFromBackend();
      } catch (err) {
        setResponseError(
          err instanceof Error ? err.message : 'Failed to update response mode.'
        );
      } finally {
        setResponseBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  const handleEvaluateResponse = useCallback(
    async (payload: ResponseEvaluatePayload): Promise<ResponsePlanOut | null> => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return null;
      }
      setResponseBusy(true);
      setResponseError(null);
      try {
        const res = await trustfabricApi.evaluateResponse(
          config.apiBaseUrl,
          payload,
          effectiveAdminToken
        );
        await syncFromBackend();
        return res.plan;
      } catch (err) {
        setResponseError(
          err instanceof Error ? err.message : 'Response policy evaluation failed.'
        );
        return null;
      } finally {
        setResponseBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  const handleApproveResponsePlan = useCallback(
    async (planId: string, reason: string, executeImmediately = true) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setResponseBusy(true);
      setResponseError(null);
      try {
        await trustfabricApi.approveResponsePlan(
          config.apiBaseUrl,
          planId,
          { reason, execute_immediately: executeImmediately },
          effectiveAdminToken
        );
        await syncFromBackend();
      } catch (err) {
        setResponseError(
          err instanceof Error ? err.message : 'Response plan approval failed.'
        );
      } finally {
        setResponseBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  const handleRejectResponsePlan = useCallback(
    async (planId: string, reason: string) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setResponseBusy(true);
      setResponseError(null);
      try {
        await trustfabricApi.rejectResponsePlan(
          config.apiBaseUrl,
          planId,
          { reason },
          effectiveAdminToken
        );
        await syncFromBackend();
      } catch (err) {
        setResponseError(
          err instanceof Error ? err.message : 'Response plan rejection failed.'
        );
      } finally {
        setResponseBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  const handleExecuteResponsePlan = useCallback(
    async (
      planId: string,
      options?: { reason?: string; simulateTargetMissing?: boolean }
    ) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setResponseBusy(true);
      setResponseError(null);
      try {
        await trustfabricApi.executeResponsePlan(
          config.apiBaseUrl,
          planId,
          {
            reason: options?.reason || undefined,
            simulate_target_missing: options?.simulateTargetMissing,
          },
          effectiveAdminToken
        );
        await syncFromBackend();
      } catch (err) {
        setResponseError(
          err instanceof Error ? err.message : 'Response plan execution failed.'
        );
      } finally {
        setResponseBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  // Stage 4F Signature Demonstration Handlers & Real Step-by-Step Loop
  const handleInitializeDemo = useCallback(async () => {
    if (!effectiveAdminToken) {
      setShowAdminModal(true);
      return;
    }
    setDemoBusy(true);
    setDemoError(null);
    setDemoLastResetResult(null);
    try {
      await trustfabricApi.initializeDemo(config.apiBaseUrl, effectiveAdminToken, true);
      await syncFromBackend();
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Demo initialization failed.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]);

  const handleStartDemo = useCallback(
    async (stepByStep: boolean) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setDemoBusy(true);
      setDemoError(null);
      setDemoLastResetResult(null);
      try {
        const effectiveModeForRole = canConfigureResponse ? demoResponseMode : undefined;
        const run = await trustfabricApi.startDemo(
          config.apiBaseUrl,
          {
            scenario_id: selectedDemoScenarioId,
            playback_speed: demoPlaybackSpeed,
            step_by_step: stepByStep,
            response_mode: effectiveModeForRole,
            include_ai_advisory: demoIncludeAiAdvisory,
            auto_approve_synthetic: canApproveOrExecuteResponse
              ? demoAutoApproveSynthetic
              : false,
          },
          effectiveAdminToken
        );
        setActiveDemoRun(run);
        await syncFromBackend();
      } catch (err) {
        setDemoError(err instanceof Error ? err.message : 'Failed to start demonstration.');
      } finally {
        setDemoBusy(false);
      }
    },
    [
      config.apiBaseUrl,
      effectiveAdminToken,
      canConfigureResponse,
      canApproveOrExecuteResponse,
      demoResponseMode,
      selectedDemoScenarioId,
      demoPlaybackSpeed,
      demoIncludeAiAdvisory,
      demoAutoApproveSynthetic,
      syncFromBackend,
    ]
  );

  const handleAdvanceDemo = useCallback(async () => {
    if (!effectiveAdminToken || !activeDemoRun) return;
    setDemoBusy(true);
    setDemoError(null);
    try {
      const updated = await trustfabricApi.advanceDemoRun(
        config.apiBaseUrl,
        activeDemoRun.run_id,
        effectiveAdminToken
      );
      setActiveDemoRun(updated);
      if (
        updated.status === 'COMPLETED' ||
        updated.status === 'FAILED' ||
        updated.status === 'STOPPED'
      ) {
        await syncFromBackend();
      }
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to advance demo stage.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, activeDemoRun, syncFromBackend]);

  const handlePauseDemo = useCallback(async () => {
    if (!effectiveAdminToken || !activeDemoRun) return;
    setDemoBusy(true);
    setDemoError(null);
    try {
      const updated = await trustfabricApi.pauseDemoRun(
        config.apiBaseUrl,
        activeDemoRun.run_id,
        effectiveAdminToken
      );
      setActiveDemoRun(updated);
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to pause demo.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, activeDemoRun]);

  const handleResumeDemo = useCallback(async () => {
    if (!effectiveAdminToken || !activeDemoRun) return;
    setDemoBusy(true);
    setDemoError(null);
    try {
      const updated = await trustfabricApi.resumeDemoRun(
        config.apiBaseUrl,
        activeDemoRun.run_id,
        effectiveAdminToken,
        demoPlaybackSpeed
      );
      setActiveDemoRun(updated);
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to resume demo.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, activeDemoRun, demoPlaybackSpeed]);

  const handleStopDemo = useCallback(async () => {
    if (!effectiveAdminToken || !activeDemoRun) return;
    setDemoBusy(true);
    setDemoError(null);
    try {
      const updated = await trustfabricApi.stopDemoRun(
        config.apiBaseUrl,
        activeDemoRun.run_id,
        effectiveAdminToken
      );
      setActiveDemoRun(updated);
      await syncFromBackend();
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to stop demo safely.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, activeDemoRun, syncFromBackend]);

  const handleRestartDemo = useCallback(async () => {
    if (!effectiveAdminToken || !activeDemoRun) return;
    setDemoBusy(true);
    setDemoError(null);
    setDemoLastResetResult(null);
    try {
      const restarted = await trustfabricApi.restartDemoRun(
        config.apiBaseUrl,
        activeDemoRun.run_id,
        effectiveAdminToken
      );
      setActiveDemoRun(restarted);
      await syncFromBackend();
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to replay demo run.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, activeDemoRun, syncFromBackend]);

  const handleResetDemo = useCallback(async () => {
    if (!effectiveAdminToken) {
      setShowAdminModal(true);
      return;
    }
    setDemoBusy(true);
    setDemoError(null);
    try {
      const res = await trustfabricApi.resetDemo(
        config.apiBaseUrl,
        effectiveAdminToken,
        'Operator reset synthetic demonstration environment'
      );
      setDemoLastResetResult(res);
      setActiveDemoRun(null);
      await syncFromBackend();
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Failed to reset synthetic demo.');
    } finally {
      setDemoBusy(false);
    }
  }, [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]);

  const handleApproveDemoResponse = useCallback(
    async (runId: string) => {
      if (!effectiveAdminToken) {
        setShowAdminModal(true);
        return;
      }
      setDemoBusy(true);
      setDemoError(null);
      try {
        const updated = await trustfabricApi.approveDemoResponse(
          config.apiBaseUrl,
          runId,
          effectiveAdminToken
        );
        setActiveDemoRun(updated);
        await syncFromBackend();
      } catch (err) {
        setDemoError(err instanceof Error ? err.message : 'Failed to approve synthetic response.');
      } finally {
        setDemoBusy(false);
      }
    },
    [config.apiBaseUrl, effectiveAdminToken, syncFromBackend]
  );

  // Automatic paced stage-advancement timer ONLY when activeDemoRun is genuinely RUNNING
  useEffect(() => {
    if (
      !activeDemoRun ||
      activeDemoRun.status !== 'RUNNING' ||
      !effectiveAdminToken ||
      demoBusy
    ) {
      return;
    }
    if (activeDemoRun.current_stage_index >= activeDemoRun.total_stages - 1) {
      return;
    }
    const intervalMs =
      demoPlaybackSpeed === 2 ? 420 : demoPlaybackSpeed === 0.5 ? 1600 : 850;
    const timer = window.setTimeout(() => {
      void handleAdvanceDemo();
    }, intervalMs);
    return () => window.clearTimeout(timer);
  }, [activeDemoRun, effectiveAdminToken, demoBusy, demoPlaybackSpeed, handleAdvanceDemo]);

  const behavioralStatuses = useMemo<Record<string, BehavioralDetectionStatus>>(() => {
    const map: Record<string, BehavioralDetectionStatus> = {};
    if (behavioralOverview) {
      for (const a of behavioralOverview.agent_assessments) {
        map[a.agent_id] = a.risk.detection_status;
      }
    }
    return map;
  }, [behavioralOverview]);

  const behavioralAssessmentsById = useMemo<
    Record<string, BehavioralAgentAssessmentOut>
  >(() => {
    const map: Record<string, BehavioralAgentAssessmentOut> = {};
    if (behavioralOverview) {
      for (const a of behavioralOverview.agent_assessments) {
        map[a.agent_id] = a;
      }
    }
    return map;
  }, [behavioralOverview]);

  const { connections: universeConnections, threatBeacons } = useMemo(
    () =>
      buildUniverseConnections({
        agents,
        resources,
        behavioralOverview,
        incidents: phantomIncidents,
        unifiedEvents,
        runtimeMessages,
        runtimeTasks,
      }),
    [agents, resources, behavioralOverview, phantomIncidents, unifiedEvents, runtimeMessages, runtimeTasks]
  );

  const globalPosturePct = useMemo(
    () =>
      computeHonestPosture({
        backendConnected,
        agents,
        incidents: phantomIncidents,
        behavioralOverview,
      }).score,
    [backendConnected, agents, phantomIncidents, behavioralOverview]
  );
  const blockedCount = backendConnected
    ? evidence.filter((e) => e.verdict !== 'authorized').length
    : 0;

  const submitAdminModal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!modalAdminKey.trim()) return;
    setModalAdminBusy(true);
    setModalAdminError(null);
    try {
      await handleAuthenticateAdmin(modalAdminKey.trim());
      setModalAdminKey('');
      setShowAdminModal(false);
    } catch (err) {
      setModalAdminError(
        err instanceof Error ? err.message : 'Invalid administrator key.'
      );
    } finally {
      setModalAdminBusy(false);
    }
  };

  const handleOpenAdminModal = useCallback(() => setShowAdminModal(true), []);
  const handleSyncAll = useCallback(() => {
    void syncFromBackend();
    void refreshRuntimeSnapshot();
  }, [syncFromBackend, refreshRuntimeSnapshot]);
  const handleClearConnection = useCallback(() => setSelectedConnection(null), []);
  const handleClearThreatBeacon = useCallback(() => setSelectedThreatBeacon(null), []);
  const handleLaunchSignatureDemo = useCallback((pres?: boolean) => {
    setSimViewMode('signature');
    setDemoPresentationMode(Boolean(pres));
    handleSelectModule('simulation');
  }, [handleSelectModule]);
  const handleLaunchHackathonDemo = useCallback(() => {
    setSimViewMode('hackathon');
    setDemoPresentationMode(false);
    handleSelectModule('simulation');
  }, [handleSelectModule]);

  return (
    <div className="relative w-screen h-screen overflow-hidden bg-[#05070B] text-slate-100">
      {/* Persistent Living 3D TrustFabric Core Universe (Code-Split Lazy WebGL Layer) */}
      <Suspense fallback={<div className="fixed inset-0 bg-[#05070B]" aria-hidden="true" />}>
        <NexusCoreScene
          agents={agents}
          resources={resources}
          activeModule={activeModule}
          selectedAgentId={selectedAgentId}
          selectedResourceId={selectedResourceId}
          layers={layers}
          cameraPreset={cameraPreset}
          zenMode={zenMode}
          behavioralStatuses={behavioralStatuses}
          latestResponseExecution={responseHistory[0] ?? null}
          universeConnections={universeConnections}
          threatBeacons={threatBeacons}
          selectedConnectionId={selectedConnection?.id ?? null}
          selectedThreatBeaconId={selectedThreatBeacon?.id ?? null}
          activeSimulation={activeThreeSimulation}
          activeDemoState={activeDemoRun}
          runtimeAgents={runtimeAgents}
          onSelectAgent={handleSelectAgent}
          onSelectResource={handleSelectResource}
          onSelectConnection={handleSelectConnection}
          onSelectThreatIndicator={handleSelectThreatIndicator}
          onReturnToUniverse={handleReturnToUniverse}
        />
      </Suspense>

      {/* Floating Spatial Navigation, Radial Module Wheel & Bottom Dock */}
      {!(demoPresentationMode && activeModule === 'simulation') && (
        <SpatialNav
          activeModule={activeModule}
          onSelectModule={handleSelectModule}
          radialOpen={radialOpen}
          onToggleRadial={(open) =>
            setRadialOpen((prev) => (typeof open === 'boolean' ? open : !prev))
          }
          zenMode={zenMode}
          onToggleZenMode={() => setZenMode((z) => !z)}
          layers={layers}
          onToggleLayer={handleToggleLayer}
          cameraPreset={cameraPreset}
          onChangeCameraPreset={setCameraPreset}
          dockCollapsed={dockCollapsed}
          onToggleDock={() => setDockCollapsed((c) => !c)}
          globalPosturePct={globalPosturePct}
          blockedCount={blockedCount}
        />
      )}

      {/* Active Environment View */}
      {!zenMode && (
        <main>
          {activeModule === 'nexus' && (
            <CommandCenterView
              agents={agents}
              resources={resources}
              threats={threats}
              evidence={evidence}
              selectedAgentId={selectedAgentId}
              selectedResourceId={selectedResourceId}
              zenMode={zenMode}
              backendStatus={backendStatus}
              backendHealth={backendHealth}
              syncLoading={syncLoading}
              syncError={syncError}
              operatorEmail={firebaseUser?.email ?? null}
              operatorRole={operatorRole}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              firestoreConnected={firestoreConnected}
              dataEventCount={dataFlows.length}
              phantomIncidentCount={phantomIncidents.length}
              phantomHealth={phantomHealth}
              proofLoopStats={proofLoopStats}
              oracleStats={oracleStats}
              phaseCPosture={phaseCPosture}
              latestSimulationRun={attackRuns[0] ?? null}
              simulationRunsCount={attackRuns.length}
              behavioralOverview={behavioralOverview}
              intelligenceOverview={intelligenceOverview}
              unifiedEvents={unifiedEvents}
              phantomIncidents={phantomIncidents}
              lastSyncedAt={lastSyncedAt}
              commandCenterTelemetry={commandCenterTelemetry}
              wsStatus={wsStatus}
              realtimeEvents={realtimeEvents}
              runtimeAgents={runtimeAgents}
              runtimeTasks={runtimeTasks}
              autonomousStatus={autonomousStatus}
              autonomousBusy={autonomousBusy}
              autonomousError={autonomousError}
              canExecuteAgentRuntime={canExecuteSimulations}
              onControlAutonomousRuntime={handleControlAutonomousRuntime}
              liveDefenses={liveDefenses}
              liveDefenseBusy={liveDefenseBusy}
              liveDefenseError={liveDefenseError}
              lastDefenseProbeResult={lastDefenseProbeResult}
              onRunLiveDefenseProbe={handleRunLiveDefenseProbe}
              lastRuntimeUpdatedAt={lastRuntimeUpdatedAt}
              selectedConnection={selectedConnection}
              selectedThreatBeacon={selectedThreatBeacon}
              responseHealth={responseHealth}
              responsePlans={responsePlans}
              responseHistory={responseHistory}
              canEvaluateResponse={canEvaluateResponse}
              canApproveOrExecuteResponse={canApproveOrExecuteResponse}
              responseBusy={responseBusy}
              onEvaluateResponse={handleEvaluateResponse}
              onApproveResponsePlan={handleApproveResponsePlan}
              onClearConnection={handleClearConnection}
              onClearThreatBeacon={handleClearThreatBeacon}
              onSelectIncidentId={handleSelectPhantomIncidentId}
              onSync={handleSyncAll}
              onSignInOperator={handleSignInOperator}
              onSignOutOperator={() => void handleSignOutOperator()}
              operatorEmailVerified={firebaseEmailVerified}
              verificationNotice={verificationNotice}
              verificationBusy={verificationBusy}
              onSendEmailVerification={handleSendEmailVerification}
              onRefreshOperatorSession={handleRefreshOperatorSession}
              onSelectAgent={handleSelectAgent}
              onSelectResource={handleSelectResource}
              onNavigate={handleSelectModule}
              onQuarantineAgent={handleQuarantineAgent}
              onLaunchSignatureDemo={handleLaunchSignatureDemo}
              onLaunchHackathonDemo={handleLaunchHackathonDemo}
            />
          )}

          {activeModule !== 'nexus' && (
            <Suspense fallback={<ViewLoadingFallback viewName={activeModule} />}>
              {activeModule === 'agents' && (
                <AgentUniverseView
              agents={agents}
              resources={resources}
              selectedAgentId={selectedAgentId}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              behavioralAssessments={behavioralAssessmentsById}
              sharedWsStatus={wsStatus}
              sharedWsDetail={wsDetail}
              sharedRealtimeEvents={realtimeEvents}
              sharedRuntimeAgents={runtimeAgents}
              sharedRuntimeTasks={runtimeTasks}
              sharedQueueSnapshot={runtimeQueue}
              sharedRuntimeMessages={runtimeMessages}
              sharedAutonomousStatus={autonomousStatus}
              autonomousBusy={autonomousBusy}
              autonomousError={autonomousError}
              canExecuteAgentRuntime={canExecuteSimulations}
              onControlAutonomousRuntime={handleControlAutonomousRuntime}
              onRefreshRuntime={refreshRuntimeSnapshot}
              onRequestAdminModal={handleOpenAdminModal}
              onSelectAgent={handleSelectAgent}
              onQuarantineAgent={handleQuarantineAgent}
              onRestoreAgent={handleRestoreAgent}
              onNavigate={handleSelectModule}
            />
          )}

          {activeModule === 'identity' && (
            <IdentityCoreView
              agents={agents}
              rawAgents={rawAgents}
              rawResources={rawResources}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onRefreshBackend={() => syncFromBackend()}
              onRevokeAgent={handleQuarantineAgent}
              onRestoreAgent={handleRestoreAgent}
            />
          )}

          {activeModule === 'datashadow' && (
            <DataShadowView
              flows={dataFlows}
              rawAgents={rawAgents}
              dataSummary={dataSummary}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onRefreshBackend={() => syncFromBackend()}
            />
          )}

          {activeModule === 'phantomnet' && (
            <PhantomNetView
              threats={threats}
              resources={resources}
              backendConnected={backendConnected}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              firestoreConnected={firestoreConnected}
              phantomHealth={phantomHealth}
              decoys={phantomDecoys}
              threatEvents={phantomThreatEvents}
              incidents={phantomIncidents}
              alerts={phantomAlerts}
              analytics={phantomAnalytics}
              scoringConfig={phantomScoringConfig}
              containmentPolicy={phantomContainmentPolicy}
              selectedIncidentDetail={selectedIncidentDetail}
              onSelectIncidentId={handleSelectPhantomIncidentId}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onRefresh={() => void syncFromBackend()}
              onContainThreat={handleContainThreat}
              onDeployDecoy={handleDeployDecoy}
              onToggleDecoyStatus={handleToggleDecoyStatus}
              onUpdateIncident={handleUpdatePhantomIncident}
              onContainIncident={handleContainPhantomIncident}
              onReleaseIncident={handleReleasePhantomIncident}
              onAcknowledgeAlert={handleAcknowledgePhantomAlert}
              onUpdateScoringConfig={handleUpdatePhantomScoringConfig}
              onUpdateContainmentPolicy={handleUpdatePhantomContainmentPolicy}
              unifiedEvents={unifiedEvents}
              attackRuns={attackRuns}
              behavioralAnomalies={behavioralOverview?.recent_anomalies ?? []}
              auditRecords={rawAuditRecords}
              lastSyncedAt={lastSyncedAt}
              onNavigateModule={handleSelectModule}
            />
          )}

          {activeModule === 'airisk' && (
            <UnifiedAIRiskIntelligenceView
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              rbacRole={rbacRole}
              isReadOnlyOperator={isReadOnlyOperator}
              canAssess={canExecuteSimulations}
              canInvestigate={canExecuteSimulations}
              canEnforce={canConfigureResponse}
              canApprove={canApproveOrExecuteResponse}
              canReport={hasPrivilegedReadAccess}
              selectedAgentId={selectedAgentId}
              runtimeTasks={runtimeTasks}
              wsStatus={wsStatus}
              onSelectAgent={(agentId) => setSelectedAgentId(agentId)}
              onRequestAdminModal={() => setShowAdminModal(true)}
            />
          )}

          {activeModule === 'simulation' && (
            <AttackSimView
              attackScenarios={attackScenarios}
              attackRuns={attackRuns}
              activeAttackRun={activeAttackRun}
              selectedAttackScenarioId={selectedAttackScenarioId}
              attackStageIndex={attackStageIndex}
              attackRunning={attackRunning}
              attackResetting={attackResetting}
              attackError={attackError}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              canExecuteSimulations={canExecuteSimulations}
              onSelectAttackScenario={(id) => {
                setSelectedAttackScenarioId(id);
                setAttackError(null);
              }}
              onExecuteAttackScenario={handleExecuteAttackScenario}
              onSelectAttackRun={(run) => {
                setActiveAttackRun(run);
                setSelectedAttackScenarioId(run.scenario_id);
                setAttackRunning(false);
                setAttackStageIndex(Math.max(0, run.stages.length - 1));
                setAttackError(null);
              }}
              onResetAttackRun={handleResetAttackRun}
              onAnalyzeSimulationRun={handleAnalyzeSimulationRun}
              canAnalyzeBehavioral={canAnalyzeBehavioral}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onNavigateModule={handleSelectModule}
              onReplayStepChange={(stepIdx) => setAttackStageIndex(stepIdx)}
              scenarios={scenarios}
              selectedScenarioId={simScenarioId}
              stepIndex={simStepIndex}
              running={simRunning}
              backendConnected={backendConnected}
              lastGatewayResponse={lastGatewayResponse}
              simError={simError}
              rawResources={rawResources}
              onSelectScenario={(id) => {
                setSimScenarioId(id);
                setSimRunning(false);
                setSimStepIndex(-1);
                setLastGatewayResponse(null);
                setSimError(null);
              }}
              onRunSimulation={handleRunSimulation}
              onRunCustomGatewayEvaluate={handleRunCustomGatewayEvaluate}
              onResetSimulation={handleResetSimulation}
              onOpenPhantomNet={() => handleSelectModule('phantomnet')}
              agents={agents}
              phantomIncidents={phantomIncidents}
              responseHealth={responseHealth}
              responseMode={responseMode}
              responsePolicies={responsePolicies}
              responsePlans={responsePlans}
              responseHistory={responseHistory}
              responseBusy={responseBusy}
              responseError={responseError}
              canConfigureResponse={canConfigureResponse}
              canEvaluateResponse={canEvaluateResponse}
              canApproveOrExecuteResponse={canApproveOrExecuteResponse}
              onRefreshResponse={() => {
                void syncFromBackend();
                void refreshRuntimeSnapshot();
              }}
              onUpdateResponseMode={handleUpdateResponseMode}
              onEvaluateResponse={handleEvaluateResponse}
              onApproveResponsePlan={handleApproveResponsePlan}
              onRejectResponsePlan={handleRejectResponsePlan}
              onExecuteResponsePlan={handleExecuteResponsePlan}
              initialSimMode={simViewMode}
              wsStatus={wsStatus}
              realtimeEvents={realtimeEvents}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              demoScenarios={demoScenarios}
              demoStatus={demoStatus}
              activeDemoRun={activeDemoRun}
              demoRuns={demoRuns}
              selectedDemoScenarioId={selectedDemoScenarioId}
              demoPlaybackSpeed={demoPlaybackSpeed}
              demoResponseMode={demoResponseMode}
              demoAutoApproveSynthetic={demoAutoApproveSynthetic}
              demoIncludeAiAdvisory={demoIncludeAiAdvisory}
              demoBusy={demoBusy}
              demoError={demoError}
              demoLastResetResult={demoLastResetResult}
              demoPresentationMode={demoPresentationMode}
              canControlDemo={canControlDemo}
              onSelectDemoScenario={(id) => {
                setSelectedDemoScenarioId(id);
                setDemoError(null);
              }}
              onChangeDemoPlaybackSpeed={setDemoPlaybackSpeed}
              onChangeDemoResponseMode={setDemoResponseMode}
              onToggleDemoAutoApprove={setDemoAutoApproveSynthetic}
              onToggleDemoAiAdvisory={setDemoIncludeAiAdvisory}
              onInitializeDemo={handleInitializeDemo}
              onStartDemo={handleStartDemo}
              onAdvanceDemo={handleAdvanceDemo}
              onPauseDemo={handlePauseDemo}
              onResumeDemo={handleResumeDemo}
              onStopDemo={handleStopDemo}
              onRestartDemo={handleRestartDemo}
              onResetDemo={handleResetDemo}
              onApproveDemoResponse={handleApproveDemoResponse}
              onSelectDemoRun={(r) => setActiveDemoRun(r)}
              onFetchDemoJsonReport={async (runId) => {
                if (!effectiveAdminToken) return null;
                return trustfabricApi.getDemoReportJson(
                  config.apiBaseUrl,
                  runId,
                  effectiveAdminToken
                );
              }}
              onFetchDemoHtmlReport={async (runId) => {
                if (!effectiveAdminToken) return null;
                return trustfabricApi.getDemoReportHtml(
                  config.apiBaseUrl,
                  runId,
                  effectiveAdminToken
                );
              }}
              onToggleDemoPresentationMode={setDemoPresentationMode}
            />
          )}

          {activeModule === 'proofloop' && (
            <ProofLoopView
              traces={proofTraces}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              onRequestAdminModal={() => setShowAdminModal(true)}
            />
          )}

          {activeModule === 'evidence' && (
            <EvidenceVaultView
              records={evidence}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              onRequestAdminModal={() => setShowAdminModal(true)}
              agents={agents}
              unifiedEvents={unifiedEvents}
              incidents={phantomIncidents}
              behavioralAnomalies={behavioralOverview?.recent_anomalies ?? []}
              intelligenceOverview={intelligenceOverview}
              auditRecords={rawAuditRecords}
              onNavigateModule={handleSelectModule}
            />
          )}

          {activeModule === 'policy' && (
            <PolicyArchitectView
              policies={policies}
              rawAgents={rawAgents}
              rawResources={rawResources}
              apiBaseUrl={config.apiBaseUrl}
              adminToken={effectiveAdminToken}
              backendConnected={backendConnected}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onRefreshBackend={() => syncFromBackend()}
            />
          )}

          {activeModule === 'analytics' && (
            <AnalyticsView
              agents={agents}
              resources={resources}
              behavioralOverview={behavioralOverview}
              latestBehavioralAnalysis={latestBehavioralAnalysis}
              intelligenceOverview={intelligenceOverview}
              incidents={phantomIncidents}
              attackRuns={attackRuns}
              unifiedEvents={unifiedEvents}
              auditRecords={rawAuditRecords}
              behavioralBusy={behavioralBusy}
              behavioralError={behavioralError}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              canAnalyzeBehavioral={canAnalyzeBehavioral}
              backendConnected={backendConnected}
              onRefreshBehavioral={() => void syncFromBackend()}
              onRunBehavioralAnalysis={handleRunBehavioralAnalysis}
              onRecalculateBaselines={handleRecalculateBehavioralBaselines}
              validationSummary={validationSummary}
              validationRuns={validationRuns}
              activeValidationRun={activeValidationRun}
              validationBusy={validationBusy}
              validationError={validationError}
              canRunValidation={canRunValidation}
              onRefreshValidation={() => void syncFromBackend()}
              onRunValidation={handleRunValidation}
              onSelectValidationRun={handleSelectValidationRun}
              onDownloadValidationReport={handleDownloadValidationReport}
              onRequestAdminModal={() => setShowAdminModal(true)}
              onNavigateModule={handleSelectModule}
              adminToken={effectiveAdminToken}
              canDetectAiSecurity={canExecuteSimulations}
              canSimulateAiSecurity={canExecuteSimulations}
              canWriteAiSecurityPolicy={canConfigureResponse}
              canApproveAiSecurityTools={canApproveOrExecuteResponse}
              canManageAgentKeys={canConfigureResponse}
              canDelegateAgentTrust={canConfigureResponse}
              canCommunicateAgentTrust={canExecuteSimulations}
            />
          )}

          {activeModule === 'config' && (
            <SystemConfigView
              config={config}
              backendStatus={backendStatus}
              backendHealth={backendHealth}
              adminAuthenticated={Boolean(effectiveAdminToken)}
              adminToken={effectiveAdminToken}
              operatorEmail={firebaseUser?.email ?? null}
              operatorUid={firebaseUser?.uid ?? null}
              operatorEmailVerified={firebaseEmailVerified}
              operatorRole={operatorRole}
              rbacRole={rbacRole}
              isReadOnlyOperator={isReadOnlyOperator}
              mfaStatus={mfaStatus}
              firestoreConnected={firestoreConnected}
              authError={authError}
              verificationNotice={verificationNotice}
              verificationBusy={verificationBusy}
              onUpdateConfig={setConfig}
              onSaveConfig={handleSaveSystemConfig}
              onTestConnection={(url) => syncFromBackend(url)}
              onAuthenticateAdmin={handleAuthenticateAdmin}
              onLogoutAdmin={handleLogoutAdmin}
              onSignInOperator={handleSignInOperator}
              onSignOutOperator={handleSignOutOperator}
              onSendEmailVerification={handleSendEmailVerification}
              onRefreshOperatorSession={handleRefreshOperatorSession}
            />
          )}
            </Suspense>
          )}
        </main>
      )}

      <OperatorAuthModal
        open={showOperatorAuthModal}
        onClose={() => setShowOperatorAuthModal(false)}
        onEmailSignIn={handleEmailSignInOperator}
        onEmailRegister={handleEmailRegisterOperator}
        onGoogleSignIn={handleGoogleSignInOperator}
        onPasswordReset={handlePasswordResetOperator}
        onOpenAdminKeyModal={() => setShowAdminModal(true)}
      />

      {/* Unobtrusive Administrator Authorization Modal (In-Memory Session Token) */}
      {showAdminModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={submitAdminModal}
            className="w-full max-w-md obsidian-glass rounded-2xl p-6 space-y-4 border border-cyan-500/40"
          >
            <div>
              <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                Administrator Authorization
              </p>
              <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                Unlock Privileged Security Mutations
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Enter the backend administrator key (`TRUSTFABRIC_ADMIN_KEY`) to obtain an in-memory
                session bearer token.
              </p>
            </div>

            <input
              type="password"
              required
              autoFocus
              value={modalAdminKey}
              onChange={(e) => setModalAdminKey(e.target.value)}
              placeholder="Administrator key"
              className="w-full px-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
            />

            {modalAdminError && (
              <p className="text-xs text-rose-300">{modalAdminError}</p>
            )}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setShowAdminModal(false);
                  setModalAdminError(null);
                }}
                className="px-4 py-2 rounded-lg bg-slate-800 text-xs font-medium text-slate-300 hover:text-white"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={modalAdminBusy}
                className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-50"
              >
                {modalAdminBusy ? 'Authenticating...' : 'Unlock Session'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
