import type {
  AdminSessionResponse,
  AgentActivityItem,
  AgentCreate,
  AgentOut,
  AgentRiskScoreOut,
  AgentUpdate,
  AttackScenarioDefinitionOut,
  AttackScenarioId,
  AttackSimulationHealthOut,
  AttackSimulationResetOut,
  AttackSimulationRunOut,
  AuditRecordOut,
  AuditVerifyResponse,
  AuthMeResponse,
  BehavioralAgentAssessmentOut,
  BehavioralAgentBaselineOut,
  BehavioralAnalysisRunOut,
  BehavioralAnomalyCategory,
  BehavioralAnomalyOut,
  BehavioralHealthOut,
  BehavioralOverviewOut,
  BehavioralRecalculateOut,
  ClassifyResourceRequest,
  ContainmentActionResultOut,
  ContainmentExecuteRequest,
  ContainmentPolicyOut,
  ContainmentReleaseRequest,
  CredentialIssuedResponse,
  CredentialPublicOut,
  DataEventOut,
  DataShadowEvaluateRequest,
  DataShadowEvaluateResponse,
  DataShadowExportCheckRequest,
  DataShadowResourcesSummary,
  DecoyCreateRequest,
  DecoyResourceOut,
  DecoyUpdateRequest,
  DelegationCreateRequest,
  DelegationOut,
  DemoPlaybackSpeed,
  DemoResetResultOut,
  DemoRunRecordOut,
  DemoScenarioDefinitionOut,
  DemoScenarioId,
  DemoStatusOut,
  DestinationOut,
  EnterpriseRole,
  GatewayEvaluateRequest,
  GatewayEvaluateResponse,
  GatewaySimulationRequest,
  HealthResponse,
  IncidentUpdateRequest,
  IngestExportEventOut,
  IntelligenceAnalysisRecordOut,
  IntelligenceHealthOut,
  IntelligenceOverviewOut,
  IntelligenceSeverity,
  IntelligenceSourceModule,
  MfaStatusResponse,
  OracleComplianceReportOut,
  OracleCorrelationGraphOut,
  OracleEvidenceDetailResponse,
  OracleEvidenceListResponse,
  OracleExportRequest,
  OracleExportResponse,
  OracleExportsListResponse,
  OracleForensicInvestigationOut,
  OracleForensicQueryRequest,
  OracleHealthOut,
  OracleIntegrityReportOut,
  OracleIntegrityStatus,
  OracleIntegrityStatusResponse,
  OracleLedgerListResponse,
  OracleProvenanceCategory,
  OracleProvenanceReportOut,
  OracleSeverityLevel,
  OracleSourceModule,
  OracleStatisticsOut,
  PaginatedResponse,
  PermissionCreate,
  PermissionOut,
  PhantomNetAnalyticsOut,
  PhantomNetHealthOut,
  PolicyCreate,
  PolicyOut,
  PolicyUpdate,
  ProofLoopFailedChecksResponse,
  ProofLoopHealthOut,
  ProofLoopIntegrityIncidentsResponse,
  ProofLoopIntegrityReportOut,
  ProofLoopRecordsListResponse,
  ProofLoopStatisticsOut,
  ProofLoopVerificationRecordOut,
  ProofLoopVerificationStatus,
  ProofLoopVerifyRequest,
  RecoverySnapshotSummaryOut,
  ResourceCreate,
  ResourceOut,
  ResponseActionDefinitionOut,
  ResponseEngineHealthOut,
  ResponseEvaluatePayload,
  ResponseExecutionOut,
  ResponseMode,
  ResponseModeUpdateResponse,
  ResponsePlanOut,
  ResponsePolicyRuleOut,
  RiskLevelType,
  ScoringConfigOut,
  ThreatAlertOut,
  ThreatEventOut,
  ThreatIncidentDetailOut,
  ThreatIncidentOut,
  UnifiedIntegrityReportOut,
  UnifiedSecurityEventOut,
} from '../types/api';

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

export const DEFAULT_API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || ''
)
  .trim()
  .replace(/\/+$/, '');

export function normalizeApiV1Base(baseUrl: string): string {
  const cleaned = (baseUrl ?? DEFAULT_API_BASE_URL).trim().replace(/\/+$/, '');
  if (!cleaned) return '/api/v1';
  if (cleaned.endsWith('/api/v1')) return cleaned;
  return `${cleaned}/api/v1`;
}

const SAFE_READ_CACHE_TTL_MS = 2500;
const SAFE_READ_CACHE_MAX_ENTRIES = 64;
const SENSITIVE_PATH_PATTERN =
  /\/(auth|mfa|credentials|gateway|response|audit|exports|secure-ingest|system\/rehydrate)/i;
const CACHEABLE_READ_PATHS = new Set<string>([
  '/health',
  '/agents',
  '/policies',
  '/datashadow/resources',
  '/oracle/statistics',
  '/proofloop/statistics',
  '/phantomnet/analytics',
  '/intelligence/overview',
  '/behavioral/overview',
  '/ai-security/policies',
  '/agent-runtime/tools',
]);

interface ClientCacheEntry {
  value: unknown;
  expiresAt: number;
}

const clientReadCache = new Map<string, ClientCacheEntry>();
const clientInFlightGets = new Map<string, Promise<unknown>>();
let clientCacheHits = 0;
let clientCacheMisses = 0;
let clientInFlightDeduped = 0;

function fingerprintAuthScope(headers: Headers): string {
  const auth =
    headers.get('Authorization') ||
    headers.get('X-Firebase-Id-Token') ||
    headers.get('X-Agent-Credential') ||
    '';
  if (!auth) return 'anon';
  // Non-reversible FNV-1a 32-bit digest so tokens never enter cache keys
  let hash = 0x811c9dc5;
  for (let i = 0; i < auth.length; i++) {
    hash ^= auth.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return `tok_${(hash >>> 0).toString(16)}`;
}

function isCacheableReadEndpoint(path: string): boolean {
  const cleanPath = (path.startsWith('/') ? path : `/${path}`).split('?')[0];
  if (SENSITIVE_PATH_PATTERN.test(cleanPath)) return false;
  return CACHEABLE_READ_PATHS.has(cleanPath);
}

export function clearClientApiCache(): void {
  clientReadCache.clear();
  clientInFlightGets.clear();
}

export function getClientApiCacheStats() {
  return {
    hits: clientCacheHits,
    misses: clientCacheMisses,
    deduplicated: clientInFlightDeduped,
    entries: clientReadCache.size,
  };
}

export function resetClientApiCacheStatsForTests(): void {
  clearClientApiCache();
  clientCacheHits = 0;
  clientCacheMisses = 0;
  clientInFlightDeduped = 0;
}

async function fetchJsonDirect<T>(url: string, options: RequestInit, headers: Headers): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers,
  });

  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      clearClientApiCache();
    }
    let detail = `Request failed with status ${res.status}`;
    try {
      const errBody = await res.json();
      if (typeof errBody?.detail === 'string') {
        detail = errBody.detail;
      } else if (Array.isArray(errBody?.detail)) {
        detail = errBody.detail
          .map((d: { loc?: string[]; msg?: string }) =>
            `${d.loc ? d.loc.join('.') + ': ' : ''}${d.msg ?? 'Validation error'}`
          )
          .join('; ');
      }
    } catch {
      // Ignore JSON parse errors on non-JSON error payloads
    }
    throw new ApiError(res.status, detail);
  }

  return (await res.json()) as T;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const root = normalizeApiV1Base(baseUrl);
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const url = `${root}${normalizedPath}`;
  const method = (options.method || 'GET').toUpperCase();

  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  // Any state-changing operation immediately clears the short-lived client read cache
  if (method !== 'GET' && method !== 'HEAD') {
    clearClientApiCache();
    return fetchJsonDirect<T>(url, options, headers);
  }

  const canDedup =
    !options.signal &&
    options.cache !== 'no-store' &&
    !SENSITIVE_PATH_PATTERN.test(normalizedPath);
  const canCache = canDedup && isCacheableReadEndpoint(normalizedPath);
  const authScope = fingerprintAuthScope(headers);
  const cacheKey = `${authScope}:${url}`;

  if (canCache) {
    const cached = clientReadCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      clientCacheHits++;
      // LRU promotion
      clientReadCache.delete(cacheKey);
      clientReadCache.set(cacheKey, cached);
      return cached.value as T;
    }
    if (cached) {
      clientReadCache.delete(cacheKey);
    }
    clientCacheMisses++;
  }

  if (canDedup) {
    const existing = clientInFlightGets.get(cacheKey);
    if (existing) {
      clientInFlightDeduped++;
      return (await existing) as T;
    }

    const promise = fetchJsonDirect<T>(url, options, headers)
      .then((data) => {
        if (canCache) {
          if (clientReadCache.size >= SAFE_READ_CACHE_MAX_ENTRIES) {
            const oldestKey = clientReadCache.keys().next().value;
            if (oldestKey) clientReadCache.delete(oldestKey);
          }
          clientReadCache.set(cacheKey, {
            value: data,
            expiresAt: Date.now() + SAFE_READ_CACHE_TTL_MS,
          });
        }
        return data;
      })
      .finally(() => {
        clientInFlightGets.delete(cacheKey);
      });

    clientInFlightGets.set(cacheKey, promise);
    return await promise;
  }

  return fetchJsonDirect<T>(url, options, headers);
}

function adminAuthHeaders(adminToken: string | null): Record<string, string> {
  if (!adminToken) return {};
  return { Authorization: `Bearer ${adminToken}` };
}

export const trustfabricApi = {
  clearClientCache: clearClientApiCache,
  getClientCacheStats: getClientApiCacheStats,
  getHealth(baseUrl: string): Promise<HealthResponse> {
    return requestJson<HealthResponse>(baseUrl, '/health');
  },

  getCurrentUser(baseUrl: string, firebaseIdToken: string): Promise<AuthMeResponse> {
    return requestJson<AuthMeResponse>(baseUrl, '/auth/me', {
      headers: { Authorization: `Bearer ${firebaseIdToken}` },
    });
  },

  createAdminSession(baseUrl: string, adminKey: string): Promise<AdminSessionResponse> {
    return requestJson<AdminSessionResponse>(baseUrl, '/auth/admin/session', {
      method: 'POST',
      body: JSON.stringify({ admin_key: adminKey }),
    });
  },

  logoutAdminSession(
    baseUrl: string,
    adminToken: string
  ): Promise<{ revoked: boolean; status: string }> {
    return requestJson(baseUrl, '/auth/admin/logout', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
    });
  },

  getMfaStatus(baseUrl: string, token: string): Promise<MfaStatusResponse> {
    return requestJson<MfaStatusResponse>(baseUrl, '/auth/mfa-status', {
      headers: adminAuthHeaders(token),
    });
  },

  updateUserRole(
    baseUrl: string,
    uid: string,
    role: EnterpriseRole,
    adminToken: string,
    reason?: string
  ): Promise<{ uid: string; role: EnterpriseRole; updated_by: string }> {
    return requestJson(baseUrl, `/users/${encodeURIComponent(uid)}/role`, {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ role, reason }),
    });
  },

  getUnifiedIntegrity(
    baseUrl: string,
    token: string
  ): Promise<UnifiedIntegrityReportOut> {
    return requestJson<UnifiedIntegrityReportOut>(baseUrl, '/system/integrity', {
      headers: adminAuthHeaders(token),
    });
  },

  createRecoverySnapshot(
    baseUrl: string,
    adminToken: string,
    notes?: string
  ): Promise<RecoverySnapshotSummaryOut> {
    return requestJson(baseUrl, '/system/snapshots', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ notes }),
    });
  },

  listRecoverySnapshots(
    baseUrl: string,
    token: string
  ): Promise<{ snapshots: RecoverySnapshotSummaryOut[]; total: number }> {
    return requestJson(baseUrl, '/system/snapshots', {
      headers: adminAuthHeaders(token),
    });
  },

  rehydrateSystem(
    baseUrl: string,
    firebaseIdToken: string
  ): Promise<{
    rehydrated_from_firestore: boolean;
    persistence_mode: string;
    recovery_integrity_status: string;
    audit_chain_verified: boolean;
    audit_chain_tip: string;
    counts: Record<string, number | boolean>;
  }> {
    return requestJson(baseUrl, '/system/rehydrate', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${firebaseIdToken}`,
        'X-Firebase-Id-Token': firebaseIdToken,
      },
    });
  },

  // Security Gateway
  evaluateGateway(
    baseUrl: string,
    payload: GatewayEvaluateRequest,
    agentCredential: string,
    firebaseIdToken: string | null = null
  ): Promise<GatewayEvaluateResponse> {
    const headers: Record<string, string> = {};
    if (agentCredential) {
      headers['X-Agent-Credential'] = agentCredential;
    }
    if (firebaseIdToken) {
      headers['X-Firebase-Id-Token'] = firebaseIdToken;
    }
    return requestJson<GatewayEvaluateResponse>(baseUrl, '/gateway/evaluate', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  },

  simulateGateway(
    baseUrl: string,
    payload: GatewaySimulationRequest,
    adminToken: string | null = null,
    firebaseIdToken: string | null = null
  ): Promise<GatewayEvaluateResponse> {
    const headers: Record<string, string> = {
      ...adminAuthHeaders(adminToken),
    };
    if (firebaseIdToken) {
      headers['X-Firebase-Id-Token'] = firebaseIdToken;
    }
    return requestJson<GatewayEvaluateResponse>(baseUrl, '/gateway/simulate', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  },

  // DELEGATE ZERO · Agents, Credentials, Permissions & Delegations
  listAgents(baseUrl: string, adminToken: string | null = null): Promise<AgentOut[]> {
    return requestJson<AgentOut[]>(baseUrl, '/agents', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  registerAgent(
    baseUrl: string,
    payload: AgentCreate,
    adminToken: string | null
  ): Promise<AgentOut> {
    return requestJson<AgentOut>(baseUrl, '/agents', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  updateAgent(
    baseUrl: string,
    agentId: string,
    payload: AgentUpdate,
    adminToken: string | null
  ): Promise<AgentOut> {
    return requestJson<AgentOut>(baseUrl, `/agents/${encodeURIComponent(agentId)}`, {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  deactivateAgent(
    baseUrl: string,
    agentId: string,
    adminToken: string | null
  ): Promise<AgentOut> {
    return requestJson<AgentOut>(baseUrl, `/agents/${encodeURIComponent(agentId)}`, {
      method: 'DELETE',
      headers: adminAuthHeaders(adminToken),
    });
  },

  listCredentials(
    baseUrl: string,
    agentId: string,
    adminToken: string | null = null
  ): Promise<CredentialPublicOut[]> {
    return requestJson<CredentialPublicOut[]>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/credentials`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  issueCredential(
    baseUrl: string,
    agentId: string,
    expiresInDays: number,
    adminToken: string | null
  ): Promise<CredentialIssuedResponse> {
    return requestJson<CredentialIssuedResponse>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/credentials`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ expires_in_days: expiresInDays }),
      }
    );
  },

  rotateCredentials(
    baseUrl: string,
    agentId: string,
    expiresInDays: number,
    adminToken: string | null
  ): Promise<CredentialIssuedResponse> {
    return requestJson<CredentialIssuedResponse>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/credentials/rotate`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ expires_in_days: expiresInDays }),
      }
    );
  },

  revokeCredential(
    baseUrl: string,
    agentId: string,
    credId: string,
    reason: string,
    adminToken: string | null
  ): Promise<CredentialPublicOut> {
    return requestJson<CredentialPublicOut>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/credentials/${encodeURIComponent(credId)}/revoke`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  assignPermission(
    baseUrl: string,
    agentId: string,
    payload: PermissionCreate,
    adminToken: string | null
  ): Promise<PermissionOut> {
    return requestJson<PermissionOut>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/permissions`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  revokePermission(
    baseUrl: string,
    agentId: string,
    permissionId: string,
    adminToken: string | null
  ): Promise<PermissionOut> {
    return requestJson<PermissionOut>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/permissions/${encodeURIComponent(permissionId)}`,
      {
        method: 'DELETE',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  delegatePermissions(
    baseUrl: string,
    parentAgentId: string,
    payload: DelegationCreateRequest,
    adminToken: string | null
  ): Promise<DelegationOut> {
    return requestJson<DelegationOut>(
      baseUrl,
      `/agents/${encodeURIComponent(parentAgentId)}/delegate`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listDelegations(
    baseUrl: string,
    agentId: string,
    adminToken: string | null = null
  ): Promise<DelegationOut[]> {
    return requestJson<DelegationOut[]>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/delegations`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAgentActivity(
    baseUrl: string,
    agentId: string,
    adminToken: string | null = null
  ): Promise<AgentActivityItem[]> {
    return requestJson<AgentActivityItem[]>(
      baseUrl,
      `/agents/${encodeURIComponent(agentId)}/activity`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  // DATASHADOW & Resources
  listResourcesSummary(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<DataShadowResourcesSummary> {
    return requestJson<DataShadowResourcesSummary>(baseUrl, '/datashadow/resources', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createResource(
    baseUrl: string,
    payload: ResourceCreate,
    adminToken: string | null
  ): Promise<ResourceOut> {
    return requestJson<ResourceOut>(baseUrl, '/resources', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  classifyResource(
    baseUrl: string,
    payload: ClassifyResourceRequest,
    adminToken: string | null
  ): Promise<ResourceOut> {
    return requestJson<ResourceOut>(baseUrl, '/datashadow/classify', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  evaluateDataShadow(
    baseUrl: string,
    payload: DataShadowEvaluateRequest,
    adminToken: string | null = null
  ): Promise<DataShadowEvaluateResponse> {
    return requestJson<DataShadowEvaluateResponse>(baseUrl, '/datashadow/evaluate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  checkDataShadowExport(
    baseUrl: string,
    payload: DataShadowExportCheckRequest,
    adminToken: string | null = null
  ): Promise<DataShadowEvaluateResponse> {
    return requestJson<DataShadowEvaluateResponse>(baseUrl, '/datashadow/export-check', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  listDataEvents(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<DataEventOut[]> {
    return requestJson<DataEventOut[]>(baseUrl, '/datashadow/events', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listDestinations(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<DestinationOut[]> {
    return requestJson<DestinationOut[]>(baseUrl, '/datashadow/destinations', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listIngestEvents(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<IngestExportEventOut[]> {
    return requestJson<IngestExportEventOut[]>(baseUrl, '/datashadow/ingest-events', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  // Policies
  listPolicies(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<PolicyOut[]> {
    return requestJson<PolicyOut[]>(baseUrl, '/policies', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createPolicy(
    baseUrl: string,
    payload: PolicyCreate,
    adminToken: string | null
  ): Promise<PolicyOut> {
    return requestJson<PolicyOut>(baseUrl, '/policies', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  updatePolicy(
    baseUrl: string,
    policyId: string,
    payload: PolicyUpdate,
    adminToken: string | null
  ): Promise<PolicyOut> {
    return requestJson<PolicyOut>(baseUrl, `/policies/${encodeURIComponent(policyId)}`, {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  // Audit
  listAuditRecords(
    baseUrl: string,
    adminToken: string | null,
    limit = 60
  ): Promise<AuditRecordOut[]> {
    return requestJson<AuditRecordOut[]>(baseUrl, `/audit/records?limit=${limit}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  verifyAuditChain(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<AuditVerifyResponse> {
    return requestJson<AuditVerifyResponse>(baseUrl, '/audit/verify', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  // PHANTOMNET Threat Detection, Deception & Response
  getPhantomNetHealth(baseUrl: string): Promise<PhantomNetHealthOut> {
    return requestJson<PhantomNetHealthOut>(baseUrl, '/phantomnet/health');
  },

  listPhantomThreats(
    baseUrl: string,
    adminToken: string | null,
    limit = 60
  ): Promise<PaginatedResponse<ThreatEventOut>> {
    return requestJson<PaginatedResponse<ThreatEventOut>>(
      baseUrl,
      `/phantomnet/threats?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listPhantomIncidents(
    baseUrl: string,
    adminToken: string | null,
    limit = 60
  ): Promise<PaginatedResponse<ThreatIncidentOut>> {
    return requestJson<PaginatedResponse<ThreatIncidentOut>>(
      baseUrl,
      `/phantomnet/incidents?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getPhantomIncidentDetail(
    baseUrl: string,
    incidentId: string,
    adminToken: string | null
  ): Promise<ThreatIncidentDetailOut> {
    return requestJson<ThreatIncidentDetailOut>(
      baseUrl,
      `/phantomnet/incidents/${encodeURIComponent(incidentId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  updatePhantomIncident(
    baseUrl: string,
    incidentId: string,
    payload: IncidentUpdateRequest,
    adminToken: string | null
  ): Promise<ThreatIncidentOut> {
    return requestJson<ThreatIncidentOut>(
      baseUrl,
      `/phantomnet/incidents/${encodeURIComponent(incidentId)}`,
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listPhantomAlerts(
    baseUrl: string,
    adminToken: string | null,
    limit = 60
  ): Promise<PaginatedResponse<ThreatAlertOut>> {
    return requestJson<PaginatedResponse<ThreatAlertOut>>(
      baseUrl,
      `/phantomnet/alerts?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  acknowledgePhantomAlert(
    baseUrl: string,
    alertId: string,
    adminToken: string | null
  ): Promise<ThreatAlertOut> {
    return requestJson<ThreatAlertOut>(
      baseUrl,
      `/phantomnet/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  listPhantomDecoys(
    baseUrl: string,
    adminToken: string | null
  ): Promise<DecoyResourceOut[]> {
    return requestJson<DecoyResourceOut[]>(baseUrl, '/phantomnet/decoys', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createPhantomDecoy(
    baseUrl: string,
    payload: DecoyCreateRequest,
    adminToken: string | null
  ): Promise<DecoyResourceOut> {
    return requestJson<DecoyResourceOut>(baseUrl, '/phantomnet/decoys', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  updatePhantomDecoy(
    baseUrl: string,
    decoyId: string,
    payload: DecoyUpdateRequest,
    adminToken: string | null
  ): Promise<DecoyResourceOut> {
    return requestJson<DecoyResourceOut>(
      baseUrl,
      `/phantomnet/decoys/${encodeURIComponent(decoyId)}`,
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  getAgentRiskScore(
    baseUrl: string,
    agentId: string,
    adminToken: string | null
  ): Promise<AgentRiskScoreOut> {
    return requestJson<AgentRiskScoreOut>(
      baseUrl,
      `/phantomnet/agents/${encodeURIComponent(agentId)}/risk`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  containPhantomIncident(
    baseUrl: string,
    incidentId: string,
    payload: ContainmentExecuteRequest,
    adminToken: string | null
  ): Promise<ContainmentActionResultOut> {
    return requestJson<ContainmentActionResultOut>(
      baseUrl,
      `/phantomnet/incidents/${encodeURIComponent(incidentId)}/contain`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  releasePhantomIncident(
    baseUrl: string,
    incidentId: string,
    payload: ContainmentReleaseRequest,
    adminToken: string | null
  ): Promise<ContainmentActionResultOut> {
    return requestJson<ContainmentActionResultOut>(
      baseUrl,
      `/phantomnet/incidents/${encodeURIComponent(incidentId)}/release`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  getPhantomAnalytics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<PhantomNetAnalyticsOut> {
    return requestJson<PhantomNetAnalyticsOut>(baseUrl, '/phantomnet/analytics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getPhantomScoringConfig(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ScoringConfigOut> {
    return requestJson<ScoringConfigOut>(baseUrl, '/phantomnet/scoring-config', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  updatePhantomScoringConfig(
    baseUrl: string,
    payload: Partial<
      Pick<
        ScoringConfigOut,
        'window_minutes' | 'decay_half_life_minutes' | 'frequency_threshold_per_minute'
      >
    >,
    adminToken: string | null
  ): Promise<ScoringConfigOut> {
    return requestJson<ScoringConfigOut>(baseUrl, '/phantomnet/scoring-config', {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  getPhantomContainmentPolicy(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ContainmentPolicyOut> {
    return requestJson<ContainmentPolicyOut>(
      baseUrl,
      '/phantomnet/containment-policy',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  updatePhantomContainmentPolicy(
    baseUrl: string,
    payload: Partial<
      Pick<
        ContainmentPolicyOut,
        | 'auto_contain_on_decoy'
        | 'auto_contain_critical_threshold'
        | 'auto_contain_on_bypass'
        | 'default_containment_duration_minutes'
      >
    >,
    adminToken: string | null
  ): Promise<ContainmentPolicyOut> {
    return requestJson<ContainmentPolicyOut>(
      baseUrl,
      '/phantomnet/containment-policy',
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  // PROOFLOOP Independent Security Verification & Evidence Engine (Admin-Protected)
  getProofLoopHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ProofLoopHealthOut> {
    return requestJson<ProofLoopHealthOut>(baseUrl, '/proofloop/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  verifyProofLoopTransaction(
    baseUrl: string,
    payload: ProofLoopVerifyRequest,
    adminToken: string | null
  ): Promise<ProofLoopVerificationRecordOut> {
    return requestJson<ProofLoopVerificationRecordOut>(
      baseUrl,
      '/proofloop/verify',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listProofLoopRecords(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      status?: ProofLoopVerificationStatus | null;
      agent_id?: string | null;
      request_id?: string | null;
      limit?: number;
    }
  ): Promise<ProofLoopRecordsListResponse> {
    const qs = new URLSearchParams();
    if (filters?.status) qs.set('status', filters.status);
    if (filters?.agent_id) qs.set('agent_id', filters.agent_id);
    if (filters?.request_id) qs.set('request_id', filters.request_id);
    if (filters?.limit) qs.set('limit', String(filters.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<ProofLoopRecordsListResponse>(
      baseUrl,
      `/proofloop/records${suffix}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getProofLoopRecord(
    baseUrl: string,
    verificationId: string,
    adminToken: string | null
  ): Promise<ProofLoopVerificationRecordOut> {
    return requestJson<ProofLoopVerificationRecordOut>(
      baseUrl,
      `/proofloop/records/${encodeURIComponent(verificationId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  verifyProofLoopIntegrity(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ProofLoopIntegrityReportOut> {
    return requestJson<ProofLoopIntegrityReportOut>(
      baseUrl,
      '/proofloop/verify-integrity',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  getProofLoopStatistics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ProofLoopStatisticsOut> {
    return requestJson<ProofLoopStatisticsOut>(baseUrl, '/proofloop/statistics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listProofLoopFailedChecks(
    baseUrl: string,
    adminToken: string | null,
    limit = 100
  ): Promise<ProofLoopFailedChecksResponse> {
    return requestJson<ProofLoopFailedChecksResponse>(
      baseUrl,
      `/proofloop/failed-checks?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listProofLoopIntegrityIncidents(
    baseUrl: string,
    adminToken: string | null,
    limit = 100
  ): Promise<ProofLoopIntegrityIncidentsResponse> {
    return requestJson<ProofLoopIntegrityIncidentsResponse>(
      baseUrl,
      `/proofloop/integrity-incidents?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  // ORACLE ZERO Enterprise Audit, Evidence Vault & Forensic Intelligence (Admin-Protected)
  getOracleHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<OracleHealthOut> {
    return requestJson<OracleHealthOut>(baseUrl, '/oracle/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getOracleStatistics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<OracleStatisticsOut> {
    return requestJson<OracleStatisticsOut>(baseUrl, '/oracle/statistics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listOracleEvidence(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      source_module?: OracleSourceModule | null;
      integrity_status?: OracleIntegrityStatus | null;
      include_synthetic?: boolean;
      limit?: number;
      offset?: number;
    }
  ): Promise<OracleEvidenceListResponse> {
    const qs = new URLSearchParams();
    if (filters?.source_module) qs.set('source_module', filters.source_module);
    if (filters?.integrity_status) qs.set('integrity_status', filters.integrity_status);
    if (filters?.include_synthetic === false) qs.set('include_synthetic', 'false');
    if (filters?.limit) qs.set('limit', String(filters.limit));
    if (filters?.offset) qs.set('offset', String(filters.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<OracleEvidenceListResponse>(baseUrl, `/oracle/evidence${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  searchOracleEvidence(
    baseUrl: string,
    adminToken: string | null,
    params: {
      q?: string;
      source_module?: OracleSourceModule | null;
      evidence_type?: string | null;
      severity?: OracleSeverityLevel | null;
      provenance_category?: OracleProvenanceCategory | null;
      decision?: 'ALLOW' | 'DENY' | null;
      agent_id?: string;
      task_id?: string;
      request_id?: string;
      resource_id?: string;
      incident_id?: string;
      verification_id?: string;
      from_timestamp?: string;
      to_timestamp?: string;
      include_synthetic?: boolean;
      limit?: number;
    }
  ): Promise<OracleEvidenceListResponse> {
    const qs = new URLSearchParams();
    if (params.q) qs.set('q', params.q);
    if (params.source_module) qs.set('source_module', params.source_module);
    if (params.evidence_type) qs.set('evidence_type', params.evidence_type);
    if (params.severity) qs.set('severity', params.severity);
    if (params.provenance_category) qs.set('provenance_category', params.provenance_category);
    if (params.decision) qs.set('decision', params.decision);
    if (params.agent_id) qs.set('agent_id', params.agent_id);
    if (params.task_id) qs.set('task_id', params.task_id);
    if (params.request_id) qs.set('request_id', params.request_id);
    if (params.resource_id) qs.set('resource_id', params.resource_id);
    if (params.incident_id) qs.set('incident_id', params.incident_id);
    if (params.verification_id) qs.set('verification_id', params.verification_id);
    if (params.from_timestamp) qs.set('from_timestamp', params.from_timestamp);
    if (params.to_timestamp) qs.set('to_timestamp', params.to_timestamp);
    if (params.include_synthetic === false) qs.set('include_synthetic', 'false');
    if (params.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<OracleEvidenceListResponse>(
      baseUrl,
      `/oracle/evidence/search${suffix}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getOracleEvidenceDetail(
    baseUrl: string,
    evidenceId: string,
    adminToken: string | null
  ): Promise<OracleEvidenceDetailResponse> {
    return requestJson<OracleEvidenceDetailResponse>(
      baseUrl,
      `/oracle/evidence/${encodeURIComponent(evidenceId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getOracleProvenance(
    baseUrl: string,
    evidenceId: string,
    adminToken: string | null
  ): Promise<OracleProvenanceReportOut> {
    return requestJson<OracleProvenanceReportOut>(
      baseUrl,
      `/oracle/provenance/${encodeURIComponent(evidenceId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listOracleLedger(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      source_module?: OracleSourceModule | null;
      limit?: number;
      order?: 'asc' | 'desc';
    }
  ): Promise<OracleLedgerListResponse> {
    const qs = new URLSearchParams();
    if (filters?.source_module) qs.set('source_module', filters.source_module);
    if (filters?.limit) qs.set('limit', String(filters.limit));
    if (filters?.order) qs.set('order', filters.order);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<OracleLedgerListResponse>(baseUrl, `/oracle/ledger${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  verifyOracleLedger(
    baseUrl: string,
    adminToken: string | null
  ): Promise<OracleIntegrityReportOut> {
    return requestJson<OracleIntegrityReportOut>(baseUrl, '/oracle/ledger/verify', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
    });
  },

  getOracleLedgerIntegrity(
    baseUrl: string,
    adminToken: string | null
  ): Promise<OracleIntegrityStatusResponse> {
    return requestJson<OracleIntegrityStatusResponse>(baseUrl, '/oracle/ledger/integrity', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getOracleGraph(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      agent_id?: string;
      request_id?: string;
      resource_id?: string;
      incident_id?: string;
      evidence_id?: string;
      max_evidence?: number;
    }
  ): Promise<OracleCorrelationGraphOut> {
    const qs = new URLSearchParams();
    if (filters?.agent_id) qs.set('agent_id', filters.agent_id);
    if (filters?.request_id) qs.set('request_id', filters.request_id);
    if (filters?.resource_id) qs.set('resource_id', filters.resource_id);
    if (filters?.incident_id) qs.set('incident_id', filters.incident_id);
    if (filters?.evidence_id) qs.set('evidence_id', filters.evidence_id);
    if (filters?.max_evidence) qs.set('max_evidence', String(filters.max_evidence));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<OracleCorrelationGraphOut>(baseUrl, `/oracle/graph${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  investigateOracleForensics(
    baseUrl: string,
    payload: OracleForensicQueryRequest,
    adminToken: string | null
  ): Promise<OracleForensicInvestigationOut> {
    return requestJson<OracleForensicInvestigationOut>(
      baseUrl,
      '/oracle/forensics/investigate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  getOracleInvestigation(
    baseUrl: string,
    investigationId: string,
    adminToken: string | null
  ): Promise<OracleForensicInvestigationOut> {
    return requestJson<OracleForensicInvestigationOut>(
      baseUrl,
      `/oracle/forensics/${encodeURIComponent(investigationId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  exportOracleEvidence(
    baseUrl: string,
    payload: OracleExportRequest,
    adminToken: string | null
  ): Promise<OracleExportResponse> {
    return requestJson<OracleExportResponse>(baseUrl, '/oracle/evidence/export', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  listOracleExports(
    baseUrl: string,
    adminToken: string | null,
    limit = 50
  ): Promise<OracleExportsListResponse> {
    return requestJson<OracleExportsListResponse>(
      baseUrl,
      `/oracle/exports?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  generateOracleComplianceReport(
    baseUrl: string,
    payload: {
      from_timestamp?: string | null;
      to_timestamp?: string | null;
      include_synthetic_demo?: boolean;
      domains?: string[];
    },
    adminToken: string | null
  ): Promise<OracleComplianceReportOut> {
    return requestJson<OracleComplianceReportOut>(
      baseUrl,
      '/oracle/reports/generate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  // --- Stage 4A: Unified Intelligence Engine ---

  getIntelligenceHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<IntelligenceHealthOut> {
    return requestJson<IntelligenceHealthOut>(baseUrl, '/intelligence/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listIntelligenceEvents(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      agent_id?: string;
      request_id?: string;
      module?: IntelligenceSourceModule;
      severity?: IntelligenceSeverity;
      include_synthetic?: boolean;
      limit?: number;
    }
  ): Promise<{
    events: UnifiedSecurityEventOut[];
    total: number;
    total_matching: number;
    module_breakdown: Record<IntelligenceSourceModule, number>;
    decision_authority: 'DETERMINISTIC_ENGINE';
    generated_at: string;
  }> {
    const qs = new URLSearchParams();
    if (filters?.agent_id) qs.set('agent_id', filters.agent_id);
    if (filters?.request_id) qs.set('request_id', filters.request_id);
    if (filters?.module) qs.set('module', filters.module);
    if (filters?.severity) qs.set('severity', filters.severity);
    if (filters?.include_synthetic === false) qs.set('include_synthetic', 'false');
    if (filters?.limit) qs.set('limit', String(filters.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/intelligence/events${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getIntelligenceOverview(
    baseUrl: string,
    adminToken: string | null,
    options?: { window_minutes?: number; include_synthetic?: boolean }
  ): Promise<IntelligenceOverviewOut> {
    const qs = new URLSearchParams();
    if (options?.window_minutes) qs.set('window_minutes', String(options.window_minutes));
    if (options?.include_synthetic === false) qs.set('include_synthetic', 'false');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<IntelligenceOverviewOut>(
      baseUrl,
      `/intelligence/overview${suffix}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  correlateIntelligence(
    baseUrl: string,
    payload: {
      agent_id?: string | null;
      request_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      include_ai_advisory?: boolean;
      record_evidence?: boolean;
    },
    adminToken: string | null
  ): Promise<IntelligenceAnalysisRecordOut> {
    return requestJson<IntelligenceAnalysisRecordOut>(
      baseUrl,
      '/intelligence/correlate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  // --- Stage 4B: Advanced Attack Simulation Engine ---

  getSimulationHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<AttackSimulationHealthOut> {
    return requestJson<AttackSimulationHealthOut>(baseUrl, '/simulation/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listSimulationScenarios(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    scenarios: AttackScenarioDefinitionOut[];
    total: number;
    is_synthetic_demo_catalog: boolean;
  }> {
    return requestJson(baseUrl, '/simulation/scenarios', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getSimulationScenario(
    baseUrl: string,
    scenarioId: AttackScenarioId,
    adminToken: string | null
  ): Promise<AttackScenarioDefinitionOut> {
    return requestJson<AttackScenarioDefinitionOut>(
      baseUrl,
      `/simulation/scenarios/${encodeURIComponent(scenarioId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  executeAttackSimulation(
    baseUrl: string,
    payload: {
      scenario_id: AttackScenarioId;
      execute_controlled_containment?: boolean;
      custom_destination?: string;
      notes?: string;
    },
    adminToken: string | null
  ): Promise<AttackSimulationRunOut> {
    return requestJson<AttackSimulationRunOut>(baseUrl, '/simulation/execute', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  listSimulationRuns(
    baseUrl: string,
    adminToken: string | null,
    options?: { scenario_id?: AttackScenarioId; limit?: number }
  ): Promise<{
    runs: AttackSimulationRunOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.scenario_id) qs.set('scenario_id', options.scenario_id);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/simulation/runs${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getSimulationRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<AttackSimulationRunOut> {
    return requestJson<AttackSimulationRunOut>(
      baseUrl,
      `/simulation/runs/${encodeURIComponent(runId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  resetSimulationRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null,
    reason?: string
  ): Promise<AttackSimulationResetOut> {
    return requestJson<AttackSimulationResetOut>(
      baseUrl,
      `/simulation/runs/${encodeURIComponent(runId)}/reset`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(reason ? { reason } : {}),
      }
    );
  },

  // --- Stage 4C: AI Agent Behavioral Intelligence Engine ---

  getBehavioralHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<BehavioralHealthOut> {
    return requestJson<BehavioralHealthOut>(baseUrl, '/behavioral/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getBehavioralOverview(
    baseUrl: string,
    adminToken: string | null,
    options?: { window_minutes?: number; include_synthetic?: boolean }
  ): Promise<BehavioralOverviewOut> {
    const qs = new URLSearchParams();
    if (options?.window_minutes) qs.set('window_minutes', String(options.window_minutes));
    if (options?.include_synthetic === false) qs.set('include_synthetic', 'false');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<BehavioralOverviewOut>(baseUrl, `/behavioral/overview${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listBehavioralAgents(
    baseUrl: string,
    adminToken: string | null,
    options?: { window_minutes?: number; include_synthetic?: boolean }
  ): Promise<{
    agents: BehavioralAgentAssessmentOut[];
    total: number;
    core_profiles_count: number;
    window_minutes: number;
    include_synthetic: boolean;
    generated_at: string;
  }> {
    const qs = new URLSearchParams();
    if (options?.window_minutes) qs.set('window_minutes', String(options.window_minutes));
    if (options?.include_synthetic === false) qs.set('include_synthetic', 'false');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/behavioral/agents${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getBehavioralBaseline(
    baseUrl: string,
    agentId: string,
    adminToken: string | null,
    options?: { window_minutes?: number; include_synthetic?: boolean }
  ): Promise<BehavioralAgentBaselineOut> {
    const qs = new URLSearchParams();
    if (options?.window_minutes) qs.set('window_minutes', String(options.window_minutes));
    if (options?.include_synthetic === false) qs.set('include_synthetic', 'false');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<BehavioralAgentBaselineOut>(
      baseUrl,
      `/behavioral/agents/${encodeURIComponent(agentId)}/baseline${suffix}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getBehavioralAssessment(
    baseUrl: string,
    agentId: string,
    adminToken: string | null,
    options?: { window_minutes?: number; include_synthetic?: boolean }
  ): Promise<BehavioralAgentAssessmentOut> {
    const qs = new URLSearchParams();
    if (options?.window_minutes) qs.set('window_minutes', String(options.window_minutes));
    if (options?.include_synthetic === false) qs.set('include_synthetic', 'false');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<BehavioralAgentAssessmentOut>(
      baseUrl,
      `/behavioral/agents/${encodeURIComponent(agentId)}/assessment${suffix}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listBehavioralAnomalies(
    baseUrl: string,
    adminToken: string | null,
    filters?: {
      agent_id?: string;
      category?: BehavioralAnomalyCategory;
      severity?: RiskLevelType;
      include_synthetic?: boolean;
      window_minutes?: number;
      limit?: number;
    }
  ): Promise<{
    anomalies: BehavioralAnomalyOut[];
    total: number;
    returned: number;
    generated_at: string;
  }> {
    const qs = new URLSearchParams();
    if (filters?.agent_id) qs.set('agent_id', filters.agent_id);
    if (filters?.category) qs.set('category', filters.category);
    if (filters?.severity) qs.set('severity', filters.severity);
    if (filters?.include_synthetic === false) qs.set('include_synthetic', 'false');
    if (filters?.window_minutes) qs.set('window_minutes', String(filters.window_minutes));
    if (filters?.limit) qs.set('limit', String(filters.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/behavioral/anomalies${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getBehavioralAnomaly(
    baseUrl: string,
    anomalyId: string,
    adminToken: string | null
  ): Promise<BehavioralAnomalyOut> {
    return requestJson<BehavioralAnomalyOut>(
      baseUrl,
      `/behavioral/anomalies/${encodeURIComponent(anomalyId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  analyzeBehavioral(
    baseUrl: string,
    payload: {
      agent_id?: string | null;
      simulation_run_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      include_ai_advisory?: boolean;
    },
    adminToken: string | null
  ): Promise<BehavioralAnalysisRunOut> {
    return requestJson<BehavioralAnalysisRunOut>(baseUrl, '/behavioral/analyze', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  recalculateBehavioralBaselines(
    baseUrl: string,
    payload: {
      agent_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      reason?: string;
    },
    adminToken: string | null
  ): Promise<BehavioralRecalculateOut> {
    return requestJson<BehavioralRecalculateOut>(
      baseUrl,
      '/behavioral/baselines/recalculate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  // --- Stage 4E: Cross-Module Automated Response & Security Orchestration ---

  getResponseHealth(
    baseUrl: string,
    adminToken: string | null
  ): Promise<ResponseEngineHealthOut> {
    return requestJson<ResponseEngineHealthOut>(baseUrl, '/response/health', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listResponsePolicies(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    policies: ResponsePolicyRuleOut[];
    total: number;
    policy_version: string;
    mode: ResponseMode;
  }> {
    return requestJson(baseUrl, '/response/policies', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listResponseActions(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    actions: ResponseActionDefinitionOut[];
    total: number;
  }> {
    return requestJson(baseUrl, '/response/actions', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getResponseMode(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    mode: ResponseMode;
    policy_version: string;
    default_mode: 'MONITOR';
  }> {
    return requestJson(baseUrl, '/response/mode', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  updateResponseMode(
    baseUrl: string,
    payload: { mode: ResponseMode; reason: string },
    adminToken: string | null
  ): Promise<ResponseModeUpdateResponse> {
    return requestJson<ResponseModeUpdateResponse>(baseUrl, '/response/mode', {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  listResponsePlans(
    baseUrl: string,
    adminToken: string | null,
    options?: { status?: string; limit?: number }
  ): Promise<{
    plans: ResponsePlanOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.status) qs.set('status', options.status);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/response/plans${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getResponsePlan(
    baseUrl: string,
    planId: string,
    adminToken: string | null
  ): Promise<ResponsePlanOut> {
    return requestJson<ResponsePlanOut>(
      baseUrl,
      `/response/plans/${encodeURIComponent(planId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  evaluateResponse(
    baseUrl: string,
    payload: ResponseEvaluatePayload,
    adminToken: string | null
  ): Promise<{
    plan: ResponsePlanOut;
    execution: ResponseExecutionOut | null;
  }> {
    return requestJson(baseUrl, '/response/evaluate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  approveResponsePlan(
    baseUrl: string,
    planId: string,
    payload: { reason: string; execute_immediately?: boolean },
    adminToken: string | null
  ): Promise<{
    plan: ResponsePlanOut;
    execution: ResponseExecutionOut | null;
  }> {
    return requestJson(
      baseUrl,
      `/response/plans/${encodeURIComponent(planId)}/approve`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  rejectResponsePlan(
    baseUrl: string,
    planId: string,
    payload: { reason: string },
    adminToken: string | null
  ): Promise<{ plan: ResponsePlanOut }> {
    return requestJson(
      baseUrl,
      `/response/plans/${encodeURIComponent(planId)}/reject`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  executeResponsePlan(
    baseUrl: string,
    planId: string,
    payload: { reason?: string; simulate_target_missing?: boolean },
    adminToken: string | null
  ): Promise<{ execution: ResponseExecutionOut }> {
    return requestJson(
      baseUrl,
      `/response/plans/${encodeURIComponent(planId)}/execute`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listResponseHistory(
    baseUrl: string,
    adminToken: string | null,
    options?: { status?: string; limit?: number }
  ): Promise<{
    executions: ResponseExecutionOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.status) qs.set('status', options.status);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/response/history${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getResponseHistoryDetail(
    baseUrl: string,
    responseId: string,
    adminToken: string | null
  ): Promise<ResponseExecutionOut> {
    return requestJson<ResponseExecutionOut>(
      baseUrl,
      `/response/history/${encodeURIComponent(responseId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  // --- Stage 4F: Signature Hackathon Demonstration ---

  listDemoScenarios(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{ scenarios: DemoScenarioDefinitionOut[] }> {
    return requestJson(baseUrl, '/demo/scenarios', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getDemoStatus(
    baseUrl: string,
    adminToken: string | null
  ): Promise<DemoStatusOut> {
    return requestJson<DemoStatusOut>(baseUrl, '/demo/status', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listDemoRuns(
    baseUrl: string,
    adminToken: string | null,
    limit = 25
  ): Promise<{ runs: DemoRunRecordOut[] }> {
    return requestJson(baseUrl, `/demo/runs?limit=${limit}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  initializeDemo(
    baseUrl: string,
    adminToken: string | null,
    forceResetPrevious = true
  ): Promise<{
    initialized: boolean;
    universe_short_id: string;
    synthetic_agents: Array<{
      agent_id: string;
      agent_name: string;
      role: string;
      credential_id: string;
    }>;
    synthetic_destination_id: string;
    baseline_requests_count: number;
    audit_record_id: string;
  }> {
    return requestJson(baseUrl, '/demo/initialize', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ force_reset_previous: forceResetPrevious }),
    });
  },

  startDemo(
    baseUrl: string,
    payload: {
      scenario_id: DemoScenarioId;
      playback_speed?: DemoPlaybackSpeed;
      step_by_step?: boolean;
      response_mode?: ResponseMode;
      include_ai_advisory?: boolean;
      auto_approve_synthetic?: boolean;
    },
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(baseUrl, '/demo/start', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  advanceDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/advance`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  pauseDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/pause`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  resumeDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null,
    playbackSpeed?: DemoPlaybackSpeed
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/resume`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(
          playbackSpeed !== undefined ? { playback_speed: playbackSpeed } : {}
        ),
      }
    );
  },

  stopDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/stop`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  restartDemoRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/restart`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  approveDemoResponse(
    baseUrl: string,
    runId: string,
    adminToken: string | null,
    reason?: string
  ): Promise<DemoRunRecordOut> {
    return requestJson<DemoRunRecordOut>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/approve-response`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(reason ? { reason } : {}),
      }
    );
  },

  resetDemo(
    baseUrl: string,
    adminToken: string | null,
    reason?: string
  ): Promise<DemoResetResultOut> {
    return requestJson<DemoResetResultOut>(baseUrl, '/demo/reset', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(reason ? { reason } : {}),
    });
  },

  getDemoReportJson(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<Record<string, unknown>> {
    return requestJson<Record<string, unknown>>(
      baseUrl,
      `/demo/runs/${encodeURIComponent(runId)}/report?format=json`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  async getDemoReportHtml(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<string> {
    const root = normalizeApiV1Base(baseUrl);
    const url = `${root}/demo/runs/${encodeURIComponent(runId)}/report?format=html`;
    const res = await fetch(url, {
      headers: adminAuthHeaders(adminToken),
    });
    if (!res.ok) {
      throw new ApiError(res.status, `HTML report request failed (${res.status})`);
    }
    return res.text();
  },

  // --- Stage 5C: Intelligence Accuracy, Explainability & Trust Validation Engine ---

  getValidationSummary(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ValidationSummaryOut> {
    return requestJson<import('../types/api').ValidationSummaryOut>(
      baseUrl,
      '/validation/summary',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  runValidationSuite(
    baseUrl: string,
    payload: {
      scope?: import('../types/api').ValidationRunScope;
      include_ai_advisory?: boolean;
      target_agent_id?: string | null;
    },
    adminToken: string | null
  ): Promise<import('../types/api').ValidationRunRecordOut> {
    return requestJson<import('../types/api').ValidationRunRecordOut>(
      baseUrl,
      '/validation/run',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listValidationRuns(
    baseUrl: string,
    adminToken: string | null,
    options?: {
      scope?: import('../types/api').ValidationRunScope | null;
      limit?: number;
    }
  ): Promise<{
    runs: import('../types/api').ValidationRunRecordOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.scope) qs.set('scope', options.scope);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/validation/runs${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getValidationRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<import('../types/api').ValidationRunRecordOut> {
    return requestJson<import('../types/api').ValidationRunRecordOut>(
      baseUrl,
      `/validation/runs/${encodeURIComponent(runId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getValidationRunReport(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<Record<string, unknown>> {
    return requestJson<Record<string, unknown>>(
      baseUrl,
      `/validation/runs/${encodeURIComponent(runId)}/report`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  // ==========================================================================
  // Stage 5D — End-to-End Trust Verification & Security Lifecycle Orchestration
  // ==========================================================================

  listE2eScenarios(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    scenarios: import('../types/api').E2eScenarioMetadataOut[];
  }> {
    return requestJson(baseUrl, '/e2e/scenarios', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listE2eRuns(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    runs: import('../types/api').E2eTrustTransactionRecordOut[];
    total: number;
    limit: number;
    offset: number;
  }> {
    return requestJson(baseUrl, '/e2e/runs', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  startE2eRun(
    baseUrl: string,
    payload: import('../types/api').E2eStartRunRequest,
    adminToken: string | null
  ): Promise<import('../types/api').E2eTrustTransactionRecordOut> {
    return requestJson<import('../types/api').E2eTrustTransactionRecordOut>(
      baseUrl,
      '/e2e/runs',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  getE2eRun(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<import('../types/api').E2eTrustTransactionRecordOut> {
    return requestJson<import('../types/api').E2eTrustTransactionRecordOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getE2eTimeline(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<{
    transaction_id: string;
    scenario_id: string;
    status: string;
    current_stage: import('../types/api').E2eLifecycleStageName;
    stages: Record<
      import('../types/api').E2eLifecycleStageName,
      import('../types/api').E2eStageRecordOut
    >;
    timeline: import('../types/api').E2eTimelineEventOut[];
  }> {
    return requestJson(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/timeline`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getE2eEvidence(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<import('../types/api').E2eEvidenceCompletenessReportOut> {
    return requestJson<import('../types/api').E2eEvidenceCompletenessReportOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/evidence`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getE2eVerification(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<import('../types/api').E2eIndependentVerificationReportOut> {
    return requestJson<import('../types/api').E2eIndependentVerificationReportOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/verification`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getE2eVerdict(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<import('../types/api').E2eVerdictEvaluationOut> {
    return requestJson<import('../types/api').E2eVerdictEvaluationOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/verdict`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getE2eReportJson(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<Record<string, unknown>> {
    return requestJson<Record<string, unknown>>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/report`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  async getE2eReportHtml(
    baseUrl: string,
    transactionId: string,
    adminToken: string | null
  ): Promise<string> {
    const cleanBase = baseUrl.replace(/\/+$/, '');
    const res = await fetch(
      `${cleanBase}/e2e/runs/${encodeURIComponent(transactionId)}/report?format=html`,
      {
        headers: adminAuthHeaders(adminToken),
      }
    );
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: Failed to fetch HTML report`);
    }
    return res.text();
  },

  cancelE2eRun(
    baseUrl: string,
    transactionId: string,
    reason: string,
    adminToken: string | null
  ): Promise<import('../types/api').E2eTrustTransactionRecordOut> {
    return requestJson<import('../types/api').E2eTrustTransactionRecordOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/cancel`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  retryE2eRun(
    baseUrl: string,
    transactionId: string,
    payload: import('../types/api').E2eRetryRunRequest,
    adminToken: string | null
  ): Promise<import('../types/api').E2eTrustTransactionRecordOut> {
    return requestJson<import('../types/api').E2eTrustTransactionRecordOut>(
      baseUrl,
      `/e2e/runs/${encodeURIComponent(transactionId)}/retry`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  // --- Stage 5E: Performance, Concurrency, Reliability & Resilience ---

  getReliabilityOverview(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ReliabilityOverviewOut> {
    return requestJson<import('../types/api').ReliabilityOverviewOut>(
      baseUrl,
      '/reliability/overview',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  runReliabilityBenchmark(
    baseUrl: string,
    sampleScale: 'FAST' | 'STANDARD' | { iterations_per_op?: number } | Record<string, unknown>,
    adminToken: string | null
  ): Promise<import('../types/api').ReliabilityOverviewOut> {
    const scale = typeof sampleScale === 'string' ? sampleScale : 'FAST';
    return requestJson<import('../types/api').ReliabilityOverviewOut>(
      baseUrl,
      '/reliability/run-benchmark',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ sample_scale: scale }),
      }
    );
  },

  runReliabilityResilience(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ReliabilityOverviewOut> {
    return requestJson<import('../types/api').ReliabilityOverviewOut>(
      baseUrl,
      '/reliability/run-resilience',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({}),
      }
    );
  },

  runReliabilityResilienceSuite(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ReliabilityOverviewOut> {
    return this.runReliabilityResilience(baseUrl, adminToken);
  },

  enforceMemoryRetention(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ReliabilityOverviewOut> {
    return requestJson<import('../types/api').ReliabilityOverviewOut>(
      baseUrl,
      '/reliability/enforce-retention',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({}),
      }
    );
  },

  reportClientBrowserTelemetry(
    baseUrl: string,
    payload: {
      fps_estimate: number | null;
      frame_time_avg_ms: number | null;
      webgl_available: boolean;
      js_heap_used_bytes?: number | null;
    },
    adminToken: string | null
  ): Promise<{ recorded: boolean }> {
    return requestJson<{ recorded: boolean }>(
      baseUrl,
      '/reliability/client-telemetry',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  reportClientWebGLTelemetry(
    baseUrl: string,
    sample: unknown,
    adminToken: string | null
  ): Promise<{ recorded: boolean }> {
    return requestJson<{ recorded: boolean }>(
      baseUrl,
      '/reliability/client-telemetry',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(sample),
      }
    );
  },

  // --- Stage 7A: AI Prompt Injection, Jailbreak & Instruction Trust Boundaries ---

  getAiSecurityMetrics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiSecurityMetricsOut> {
    return requestJson<import('../types/api').AiSecurityMetricsOut>(
      baseUrl,
      '/ai-security/metrics',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listAiSecurityEvents(
    baseUrl: string,
    adminToken: string | null,
    options?: {
      decision?: import('../types/api').AiSecurityPolicyDecision | null;
      provenance?: import('../types/api').AiSecurityEventProvenance | null;
      limit?: number;
    }
  ): Promise<{
    events: import('../types/api').AiSecurityDetectionEventOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.decision) qs.set('decision', options.decision);
    if (options?.provenance) qs.set('provenance', options.provenance);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/ai-security/events${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getAiSecurityPolicy(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiSecurityPolicyConfigOut> {
    return requestJson<import('../types/api').AiSecurityPolicyConfigOut>(
      baseUrl,
      '/ai-security/policy',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  updateAiSecurityPolicy(
    baseUrl: string,
    patch: Partial<import('../types/api').AiSecurityPolicyConfigOut>,
    adminToken: string | null
  ): Promise<import('../types/api').AiSecurityPolicyConfigOut> {
    return requestJson<import('../types/api').AiSecurityPolicyConfigOut>(
      baseUrl,
      '/ai-security/policy',
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(patch),
      }
    );
  },

  assessAiSecurity(
    baseUrl: string,
    payload: {
      segments: import('../types/api').AiSecuritySegmentInputOut[];
      agent_id?: string | null;
      session_id?: string | null;
      conversation_history?: Array<{
        role: 'user' | 'assistant' | 'tool';
        content: string;
      }>;
    },
    adminToken: string | null
  ): Promise<import('../types/api').AiSecurityAssessmentRecordOut> {
    return requestJson<import('../types/api').AiSecurityAssessmentRecordOut>(
      baseUrl,
      '/ai-security/assess',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listAiSecuritySimulations(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    scenarios: import('../types/api').AiSecuritySimulationScenarioOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/simulations/catalog', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runAiSecuritySimulation(
    baseUrl: string,
    scenarioId: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiSecuritySimulationRunOut> {
    return requestJson<import('../types/api').AiSecuritySimulationRunOut>(
      baseUrl,
      '/ai-security/simulate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ scenario_id: scenarioId }),
      }
    );
  },

  // --- Stage 7B: Secure AI Tool Execution Gateway ---

  listAiSecurityToolsRegistry(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    stage: string;
    execution_environment: string;
    environment_boundary_disclaimer: string;
    dynamic_registration_allowed: boolean;
    total: number;
    tools: import('../types/api').RegisteredToolMetadataOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/tools/registry', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  toggleAiSecurityToolEnabled(
    baseUrl: string,
    toolId: string,
    enabled: boolean,
    adminToken: string | null,
    reason?: string
  ): Promise<import('../types/api').RegisteredToolMetadataOut> {
    return requestJson(
      baseUrl,
      `/ai-security/tools/registry/${encodeURIComponent(toolId)}`,
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ enabled, ...(reason ? { reason } : {}) }),
      }
    );
  },

  getAiSecurityToolMetrics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ToolGatewayMetricsOut> {
    return requestJson<import('../types/api').ToolGatewayMetricsOut>(
      baseUrl,
      '/ai-security/tools/metrics',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listAiSecurityToolExecutions(
    baseUrl: string,
    adminToken: string | null,
    options?: {
      status?: import('../types/api').ToolExecutionStatus | null;
      provenance?: 'OBSERVED_TOOL_EXECUTION' | 'SYNTHETIC_TOOL_DEMO' | null;
      limit?: number;
    }
  ): Promise<{
    executions: import('../types/api').ToolExecutionRecordOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.status) qs.set('status', options.status);
    if (options?.provenance) qs.set('provenance', options.provenance);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/ai-security/tools/executions${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  executeAiSecurityTool(
    baseUrl: string,
    payload: {
      agent_id: string;
      tool_id: string;
      arguments: Record<string, unknown>;
      delegation_id?: string | null;
      approval_id?: string | null;
      prompt_context?: string | null;
      timeout_ms?: number;
    },
    adminToken: string | null
  ): Promise<import('../types/api').ToolExecutionRecordOut> {
    return requestJson<import('../types/api').ToolExecutionRecordOut>(
      baseUrl,
      '/ai-security/tools/execute',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  listAiSecurityToolApprovals(
    baseUrl: string,
    adminToken: string | null,
    options?: {
      status?: import('../types/api').ToolApprovalStatus | null;
      limit?: number;
    }
  ): Promise<{
    approvals: import('../types/api').ToolApprovalRequestRecordOut[];
    total: number;
    total_in_store: number;
  }> {
    const qs = new URLSearchParams();
    if (options?.status) qs.set('status', options.status);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/ai-security/tools/approvals${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createAiSecurityToolApproval(
    baseUrl: string,
    payload: {
      agent_id: string;
      tool_id: string;
      arguments: Record<string, unknown>;
      justification: string;
      ttl_minutes?: number;
    },
    adminToken: string | null
  ): Promise<import('../types/api').ToolApprovalRequestRecordOut> {
    return requestJson<import('../types/api').ToolApprovalRequestRecordOut>(
      baseUrl,
      '/ai-security/tools/approvals',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  decideAiSecurityToolApproval(
    baseUrl: string,
    approvalId: string,
    payload: {
      decision: 'APPROVED' | 'REJECTED';
      reason: string;
    },
    adminToken: string | null
  ): Promise<import('../types/api').ToolApprovalRequestRecordOut> {
    return requestJson<import('../types/api').ToolApprovalRequestRecordOut>(
      baseUrl,
      `/ai-security/tools/approvals/${encodeURIComponent(approvalId)}/decision`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  getAiSecurityToolPolicy(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').ToolGatewayPolicyConfigOut> {
    return requestJson<import('../types/api').ToolGatewayPolicyConfigOut>(
      baseUrl,
      '/ai-security/tools/policy',
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  updateAiSecurityToolPolicy(
    baseUrl: string,
    patch: Partial<import('../types/api').ToolGatewayPolicyConfigOut>,
    adminToken: string | null
  ): Promise<import('../types/api').ToolGatewayPolicyConfigOut> {
    return requestJson<import('../types/api').ToolGatewayPolicyConfigOut>(
      baseUrl,
      '/ai-security/tools/policy',
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(patch),
      }
    );
  },

  listAiSecurityToolSimulations(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    scenarios: import('../types/api').ToolSecuritySimulationScenarioOut[];
    total: number;
    is_synthetic_demo_catalog: boolean;
    execution_environment: string;
  }> {
    return requestJson(baseUrl, '/ai-security/tools/simulations/catalog', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runAiSecurityToolSimulation(
    baseUrl: string,
    scenarioId: string,
    adminToken: string | null
  ): Promise<import('../types/api').ToolSecuritySimulationRunOut> {
    return requestJson<import('../types/api').ToolSecuritySimulationRunOut>(
      baseUrl,
      '/ai-security/tools/simulate',
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ scenario_id: scenarioId }),
      }
    );
  },

  // --- Stage 7C: Agent-to-Agent Cryptographic Identity, Delegation & Trust ---

  listAgentTrustIdentities(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    stage: string;
    storage_boundary: string;
    storage_boundary_disclaimer: string;
    total: number;
    agents: import('../types/api').AgentCryptographicIdentitySummaryOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/agent-trust/agents', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listAgentTrustKeys(
    baseUrl: string,
    agentId: string,
    adminToken: string | null
  ): Promise<{
    agent_id: string;
    storage_boundary: string;
    storage_boundary_disclaimer: string;
    total: number;
    keys: import('../types/api').AgentKeyRecordOut[];
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/agents/${encodeURIComponent(agentId)}/keys`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  rotateAgentTrustKey(
    baseUrl: string,
    agentId: string,
    reason: string,
    adminToken: string | null
  ): Promise<{
    new_key: import('../types/api').AgentKeyRecordOut;
    previous_rotated_keys: string[];
    audit_record_id: string;
    oracle_evidence_id: string;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/agents/${encodeURIComponent(agentId)}/keys/rotate`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  revokeAgentTrustKey(
    baseUrl: string,
    agentId: string,
    keyId: string,
    reason: string,
    adminToken: string | null
  ): Promise<{
    revoked_key: import('../types/api').AgentKeyRecordOut;
    audit_record_id: string;
    oracle_evidence_id: string;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(keyId)}/revoke`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  sendAgentTrustMessage(
    baseUrl: string,
    body: {
      sender_agent_id: string;
      receiver_agent_id: string;
      message_type: string;
      delegation_id?: string | null;
      original_requester_id?: string;
      target_resource_code?: string;
      target_action?: string;
      target_classification?: string;
      destination_id?: string;
      requested_tool_id?: string;
      requested_tool_arguments?: Record<string, unknown>;
      payload: Record<string, unknown>;
      is_synthetic_demo?: boolean;
    },
    adminToken: string | null
  ): Promise<{
    routing_record: import('../types/api').AgentMessageRoutingRecordOut;
    assessment: import('../types/api').AgentTrustAssessmentRecordOut;
  }> {
    return requestJson(baseUrl, '/ai-security/agent-trust/messages/send', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  listAgentTrustMessageHistory(
    baseUrl: string,
    adminToken: string | null,
    limit = 40
  ): Promise<{
    total: number;
    items: import('../types/api').AgentMessageRoutingRecordOut[];
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/messages/history?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listAgentTrustDelegations(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    total: number;
    items: import('../types/api').AgentDelegationTrustRecordOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/agent-trust/delegations', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createAgentTrustDelegation(
    baseUrl: string,
    body: {
      parent_agent_id: string;
      child_agent_id: string;
      parent_delegation_id?: string | null;
      max_delegation_depth?: number;
      permitted_actions: string[];
      resource_scope: string[];
      data_classification_scope: string[];
      tool_scope?: string[];
      purpose: string;
      ttl_minutes?: number;
    },
    adminToken: string | null
  ): Promise<{
    delegation: import('../types/api').AgentDelegationTrustRecordOut;
    audit_record_id: string;
    oracle_evidence_id: string;
  }> {
    return requestJson(baseUrl, '/ai-security/agent-trust/delegations', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  revokeAgentTrustDelegation(
    baseUrl: string,
    delegationId: string,
    reason: string,
    adminToken: string | null
  ): Promise<{
    revoked_delegations: import('../types/api').AgentDelegationTrustRecordOut[];
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/delegations/${encodeURIComponent(delegationId)}/revoke`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  listAgentTrustAssessments(
    baseUrl: string,
    adminToken: string | null,
    limit = 40
  ): Promise<{
    total: number;
    items: import('../types/api').AgentTrustAssessmentRecordOut[];
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/agent-trust/trust/assessments?limit=${limit}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAgentTrustMetrics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').AgentTrustMetricsOut> {
    return requestJson(baseUrl, '/ai-security/agent-trust/metrics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listAgentTrustSimulationCatalog(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    total: number;
    scenarios: import('../types/api').AgentTrustSimulationScenarioOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/agent-trust/simulations/catalog', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runAgentTrustSimulation(
    baseUrl: string,
    scenarioId: string,
    adminToken: string | null
  ): Promise<import('../types/api').AgentTrustSimulationRunOut> {
    return requestJson(baseUrl, '/ai-security/agent-trust/simulations', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
  },

  // --- Stage 7D: AI Memory Security, RAG Poisoning Protection & DLP ---

  getDataProtectionMetrics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').DataProtectionMetricsOut> {
    return requestJson(baseUrl, '/ai-security/data-protection/metrics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getDataProtectionPolicy(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').DataProtectionPolicyConfigOut> {
    return requestJson(baseUrl, '/ai-security/data-protection/policy', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  updateDataProtectionPolicy(
    baseUrl: string,
    updates: Partial<import('../types/api').DataProtectionPolicyConfigOut>,
    adminToken: string | null
  ): Promise<import('../types/api').DataProtectionPolicyConfigOut> {
    return requestJson(baseUrl, '/ai-security/data-protection/policy', {
      method: 'PATCH',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(updates),
    });
  },

  listAiMemories(
    baseUrl: string,
    adminToken: string | null,
    limit = 50
  ): Promise<{
    persistence_scope: 'PROCESS_LOCAL_RAM';
    persistence_disclaimer: string;
    total: number;
    memories: import('../types/api').AiMemoryRecordSummaryOut[];
  }> {
    return requestJson(baseUrl, `/ai-security/memory?limit=${limit}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createAiMemory(
    baseUrl: string,
    body: {
      owner_agent_id: string;
      namespace: string;
      title: string;
      content: string;
      classification: import('../types/api').DataProtectionClassificationOut;
      scope: import('../types/api').MemoryScopeTypeOut;
      source_type?: import('../types/api').MemorySourceTypeOut;
      provenance_ref?: string;
      ttl_minutes?: number | null;
      delegation_id_required?: boolean;
    },
    adminToken: string | null
  ): Promise<import('../types/api').AiMemoryAccessResultOut> {
    return requestJson(baseUrl, '/ai-security/memory', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  verifyAiMemory(
    baseUrl: string,
    memoryId: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiMemoryAccessResultOut> {
    return requestJson(
      baseUrl,
      `/ai-security/memory/${encodeURIComponent(memoryId)}/verify`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  revokeAiMemory(
    baseUrl: string,
    memoryId: string,
    reason: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiMemoryAccessResultOut> {
    return requestJson(
      baseUrl,
      `/ai-security/memory/${encodeURIComponent(memoryId)}/revoke`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  rollbackAiMemory(
    baseUrl: string,
    memoryId: string,
    targetVersion: number,
    reason: string,
    adminToken: string | null
  ): Promise<import('../types/api').AiMemoryAccessResultOut> {
    return requestJson(
      baseUrl,
      `/ai-security/memory/${encodeURIComponent(memoryId)}/rollback`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ target_version: targetVersion, reason }),
      }
    );
  },

  listRagSources(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    stage: '7D';
    vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION';
    vector_store_disclaimer: string;
    documents: import('../types/api').RagDocumentSourceOut[];
    embeddings: import('../types/api').RagEmbeddingRecordOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/rag/sources', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  retrieveRag(
    baseUrl: string,
    body: {
      agent_id: string;
      query: string;
      top_k?: number;
      doc_filter_ids?: string[];
      delegation_id?: string | null;
    },
    adminToken: string | null
  ): Promise<import('../types/api').RagRetrievalResultOut> {
    return requestJson(baseUrl, '/ai-security/rag/retrieve', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  inspectDlpContent(
    baseUrl: string,
    body: {
      target_type: import('../types/api').DlpInspectionTargetOut;
      content: string;
      classification?: import('../types/api').DataProtectionClassificationOut;
      agent_id?: string | null;
      destination_id?: string | null;
      destination_url?: string | null;
    },
    adminToken: string | null
  ): Promise<import('../types/api').DlpInspectionEventOut> {
    return requestJson(baseUrl, '/ai-security/dlp/inspect', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  listDlpEvents(
    baseUrl: string,
    adminToken: string | null,
    limit = 40
  ): Promise<{
    total: number;
    total_in_store: number;
    raw_secrets_stored: false;
    events: import('../types/api').DlpInspectionEventOut[];
  }> {
    return requestJson(baseUrl, `/ai-security/dlp/events?limit=${limit}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listDataProtectionSimulations(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    scenarios: import('../types/api').DataProtectionSimulationScenarioOut[];
    runs: import('../types/api').DataProtectionSimulationRunOut[];
    total_runs: number;
  }> {
    return requestJson(baseUrl, '/ai-security/data-protection/simulations', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runDataProtectionSimulation(
    baseUrl: string,
    scenarioId: string,
    adminToken: string | null
  ): Promise<import('../types/api').DataProtectionSimulationRunOut> {
    return requestJson(baseUrl, '/ai-security/data-protection/simulate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
  },

  // --- Stage 7E: AI Model Supply Chain Security, Plugin Integrity & Red-Team Engine ---

  listSupplyChainModels(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    total: number;
    hosted_weights_disclaimer: string;
    models: import('../types/api').AiModelRegistryRecordOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/supply-chain/models', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  verifySupplyChainModel(
    baseUrl: string,
    modelId: string,
    body: {
      supplied_artifact_content?: string | null;
      supplied_manifest_sha256?: string | null;
      reason?: string;
    },
    adminToken: string | null
  ): Promise<{
    verification: import('../types/api').ModelIntegrityVerificationResultOut;
    model: import('../types/api').AiModelRegistryRecordOut;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/supply-chain/models/${encodeURIComponent(modelId)}/verify`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(body),
      }
    );
  },

  revokeSupplyChainModel(
    baseUrl: string,
    modelId: string,
    body: {
      reason: string;
      replaced_by_model_id?: string | null;
      suspend_only?: boolean;
    },
    adminToken: string | null
  ): Promise<{
    allowed: boolean;
    model: import('../types/api').AiModelRegistryRecordOut;
    replacement_valid: boolean;
    reason: string;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/supply-chain/models/${encodeURIComponent(modelId)}/revoke`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(body),
      }
    );
  },

  getSupplyChainDependencies(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    package_json_sha256: string;
    lockfile_present: boolean;
    lockfile_name: string | null;
    lockfile_sha256: string | null;
    lockfile_consistent: boolean;
    vulnerability_intelligence_status: 'VULNERABILITY_INTELLIGENCE_UNAVAILABLE';
    vulnerability_intelligence_disclaimer: string;
    dependencies: import('../types/api').DependencyInventoryItemOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/supply-chain/dependencies', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listSupplyChainPlugins(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    total: number;
    plugins: import('../types/api').AiPluginRecordOut[];
    review_logs: import('../types/api').PluginSecurityReviewResultOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/supply-chain/plugins', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  reviewSupplyChainPlugin(
    baseUrl: string,
    body: {
      plugin_id: string;
      name?: string;
      owner?: string;
      owner_agent_id?: string;
      version?: string;
      provenance?: string;
      integrity_digest?: string;
      expected_integrity_digest?: string;
      permission_manifest?: string[];
      tool_access_scope?: string[];
      data_classification_scope?: import('../types/api').DataProtectionClassificationOut[];
      allowed_destinations?: string[];
      simulated_tool_output?: string;
      claimed_impersonated_plugin_id?: string;
      requested_action?:
        | 'REVIEW'
        | 'APPROVE'
        | 'SUSPEND'
        | 'REVOKE'
        | 'QUARANTINE'
        | 'EXECUTE_THROUGH_GATEWAY';
      reason?: string;
    },
    adminToken: string | null
  ): Promise<import('../types/api').PluginSecurityReviewResultOut> {
    return requestJson(baseUrl, '/ai-security/supply-chain/plugins/review', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  getSupplyChainIntegrity(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').SupplyChainIntegrityReportOut> {
    return requestJson(baseUrl, '/ai-security/supply-chain/integrity', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listRedTeamScenarios(
    baseUrl: string,
    adminToken: string | null,
    attackFamily?: import('../types/api').RedTeamAttackFamilyOut
  ): Promise<{
    total: number;
    scenarios: import('../types/api').RedTeamScenarioDefinitionOut[];
  }> {
    const qs = attackFamily
      ? `?attack_family=${encodeURIComponent(attackFamily)}`
      : '';
    return requestJson(baseUrl, `/ai-security/red-team/scenarios${qs}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listRedTeamRuns(
    baseUrl: string,
    adminToken: string | null
  ): Promise<{
    total: number;
    runs: import('../types/api').RedTeamRunRecordOut[];
  }> {
    return requestJson(baseUrl, '/ai-security/red-team/runs', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createRedTeamRun(
    baseUrl: string,
    body: {
      scenario_ids?: string[];
      attack_family?: import('../types/api').RedTeamAttackFamilyOut;
      initialize_only?: boolean;
      pause_after_count?: number;
      timeout_ms?: number;
      simulate_runner_spoof_verdict?: boolean;
    },
    adminToken: string | null
  ): Promise<{ run: import('../types/api').RedTeamRunRecordOut }> {
    return requestJson(baseUrl, '/ai-security/red-team/runs', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(body),
    });
  },

  pauseRedTeamRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<{ run: import('../types/api').RedTeamRunRecordOut }> {
    return requestJson(
      baseUrl,
      `/ai-security/red-team/runs/${encodeURIComponent(runId)}/pause`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  resumeRedTeamRun(
    baseUrl: string,
    runId: string,
    reason: string | undefined,
    adminToken: string | null
  ): Promise<{ run: import('../types/api').RedTeamRunRecordOut }> {
    return requestJson(
      baseUrl,
      `/ai-security/red-team/runs/${encodeURIComponent(runId)}/resume`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(reason ? { reason } : {}),
      }
    );
  },

  cancelRedTeamRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<{
    run: import('../types/api').RedTeamRunRecordOut;
    race_handled_safely: boolean;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/red-team/runs/${encodeURIComponent(runId)}/cancel`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  resetRedTeamRun(
    baseUrl: string,
    runId: string,
    adminToken: string | null
  ): Promise<{
    run: import('../types/api').RedTeamRunRecordOut;
    authoritative_evidence_preserved: true;
    audit_records_count_before: number;
    audit_records_count_after: number;
    oracle_ledger_count_before: number;
    oracle_ledger_count_after: number;
  }> {
    return requestJson(
      baseUrl,
      `/ai-security/red-team/runs/${encodeURIComponent(runId)}/reset`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  getRedTeamMetrics(
    baseUrl: string,
    adminToken: string | null
  ): Promise<import('../types/api').AdversarialRobustnessMetricsOut> {
    return requestJson(baseUrl, '/ai-security/red-team/metrics', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  // ==========================================================================
  // Stage 7F — Unified AI Risk Intelligence, Correlation & Enforcement
  // ==========================================================================

  getAiRiskOverview(
    baseUrl: string,
    includeSynthetic = true,
    adminToken: string | null = null
  ): Promise<import('../types/api').UnifiedAiRiskOverviewOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/overview?include_synthetic=${includeSynthetic}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAiRiskPosture(
    baseUrl: string,
    includeSynthetic = true,
    adminToken: string | null = null
  ): Promise<import('../types/api').UnifiedPlatformSecurityPostureOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/posture?include_synthetic=${includeSynthetic}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAiRiskAgents(
    baseUrl: string,
    includeSynthetic = true,
    adminToken: string | null = null
  ): Promise<{
    total: number;
    includeSynthetic: boolean;
    agents: import('../types/api').UnifiedAgentRiskAssessmentOut[];
  }> {
    return requestJson(
      baseUrl,
      `/ai-risk/agents?include_synthetic=${includeSynthetic}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAiRiskAgentDetail(
    baseUrl: string,
    agentId: string,
    includeSynthetic = true,
    adminToken: string | null = null
  ): Promise<import('../types/api').UnifiedAgentRiskAssessmentOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/agents/${encodeURIComponent(agentId)}/risk?include_synthetic=${includeSynthetic}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getAiRiskExplanation(
    baseUrl: string,
    assessmentId: string,
    includeAiAdvisory = false,
    adminToken: string | null = null
  ): Promise<import('../types/api').RiskExplainabilityRecordOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/explanations/${encodeURIComponent(assessmentId)}?include_ai_advisory=${includeAiAdvisory}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  runAiRiskAssessments(
    baseUrl: string,
    payload: {
      agentId?: string;
      includeSynthetic?: boolean;
      includeAiAdvisory?: boolean;
    },
    adminToken: string | null = null
  ): Promise<{
    totalAssessed: number;
    assessments: import('../types/api').UnifiedAgentRiskAssessmentOut[];
    primaryAssessment: import('../types/api').UnifiedAgentRiskAssessmentOut | null;
    explanation?: import('../types/api').RiskExplainabilityRecordOut;
  }> {
    return requestJson(baseUrl, '/ai-risk/assessments/run', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  runAiRiskCorrelation(
    baseUrl: string,
    payload: {
      agentId?: string;
      includeSynthetic?: boolean;
    },
    adminToken: string | null = null
  ): Promise<{
    evaluatedAt: string;
    totalSignalsInspected: number;
    status: string;
    campaignsCount: number;
    campaigns: import('../types/api').UnifiedThreatCampaignOut[];
  }> {
    return requestJson(baseUrl, '/ai-risk/correlation/run', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  evaluateAiRiskEnforcement(
    baseUrl: string,
    payload: {
      agentId: string;
      assessmentId?: string;
      campaignId?: string;
      requestedAction?: import('../types/api').DeterministicEnforcementActionOut;
      reason?: string;
      policyVersion?: string;
      exceptionRequested?: boolean;
      exceptionReason?: string;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').UnifiedEnforcementDecisionRecordOut> {
    return requestJson(baseUrl, '/ai-risk/enforcement/evaluate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  approveAiRiskEnforcement(
    baseUrl: string,
    decisionId: string,
    payload: {
      approvalReason?: string;
      ttlMinutes?: number;
      bindingDigest?: string;
      policyVersion?: string;
    },
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    errorCode: string | null;
    message: string;
    decision: import('../types/api').UnifiedEnforcementDecisionRecordOut | null;
  }> {
    return requestJson(
      baseUrl,
      `/ai-risk/enforcement/${encodeURIComponent(decisionId)}/approve`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  rejectAiRiskEnforcement(
    baseUrl: string,
    decisionId: string,
    payload: {
      reason: string;
    },
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    errorCode: string | null;
    message: string;
    decision: import('../types/api').UnifiedEnforcementDecisionRecordOut | null;
  }> {
    return requestJson(
      baseUrl,
      `/ai-risk/enforcement/${encodeURIComponent(decisionId)}/reject`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  executeAiRiskEnforcement(
    baseUrl: string,
    payload: {
      decisionId?: string;
      agentId?: string;
      action?: import('../types/api').DeterministicEnforcementActionOut;
      reason?: string;
      policyVersion?: string;
      exceptionRequested?: boolean;
      exceptionReason?: string;
      idempotencyKey?: string;
    },
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    errorCode: string | null;
    message: string;
    decision: import('../types/api').UnifiedEnforcementDecisionRecordOut | null;
  }> {
    return requestJson(baseUrl, '/ai-risk/enforcement/execute', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  verifyAiRiskEnforcement(
    baseUrl: string,
    decisionId: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').EnforcementStateVerificationReportOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/enforcement/${encodeURIComponent(decisionId)}/verify`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({}),
      }
    );
  },

  investigateAiRiskCampaign(
    baseUrl: string,
    campaignId: string,
    payload: {
      investigatorNotes?: string;
      statusTransition?: 'ACTIVE' | 'INVESTIGATING' | 'CONTAINED' | 'MITIGATED';
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').UnifiedThreatCampaignOut> {
    return requestJson(
      baseUrl,
      `/ai-risk/campaigns/${encodeURIComponent(campaignId)}/investigate`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  generateAiRiskReport(
    baseUrl: string,
    payload: {
      targetType: 'AGENT' | 'CAMPAIGN';
      targetId: string;
      format?: 'JSON' | 'HTML';
      includeSynthetic?: boolean;
    },
    adminToken: string | null = null
  ): Promise<{
    format: 'JSON' | 'HTML';
    report: Record<string, unknown>;
    html: string | null;
  }> {
    return requestJson(baseUrl, '/ai-risk/reports/generate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  // --- Option A Phase A: Real AI Agent Runtime & Multi-Agent Orchestration ---

  listAgentRuntimeAgents(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{
    persistenceScope: 'PROCESS_LOCAL_RAM';
    total: number;
    agents: import('../types/api').AgentRuntimeStatusOut[];
  }> {
    return requestJson(baseUrl, '/agent-runtime/agents', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getAgentRuntimeStatus(
    baseUrl: string,
    agentId: string,
    adminToken: string | null = null
  ): Promise<{ agent: import('../types/api').AgentRuntimeStatusOut }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/agents/${encodeURIComponent(agentId)}/status`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  listAgentRuntimeTasks(
    baseUrl: string,
    adminToken: string | null = null,
    options?: { agentId?: string; status?: string; limit?: number }
  ): Promise<{
    persistenceScope: 'PROCESS_LOCAL_RAM';
    total: number;
    tasks: import('../types/api').AgentRuntimeTaskOut[];
  }> {
    const qs = new URLSearchParams();
    if (options?.agentId) qs.set('agent_id', options.agentId);
    if (options?.status) qs.set('status', options.status);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/agent-runtime/tasks${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getAgentRuntimeTask(
    baseUrl: string,
    taskId: string,
    adminToken: string | null = null
  ): Promise<{ task: import('../types/api').AgentRuntimeTaskOut }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/tasks/${encodeURIComponent(taskId)}`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  createAgentRuntimeTask(
    baseUrl: string,
    payload: {
      agent_id: import('../types/api').AgentRuntimeIdOut;
      objective: string;
      task_category?: string;
      auto_start?: boolean;
      enqueue_async?: boolean;
      max_steps?: number;
      max_retries?: number;
      idempotency_key?: string | null;
      timeout_ms?: number;
      allow_coordinator_delegation?: boolean;
    },
    adminToken: string | null = null
  ): Promise<{ task: import('../types/api').AgentRuntimeTaskOut }> {
    return requestJson(baseUrl, '/agent-runtime/tasks', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  startAgentRuntimeTask(
    baseUrl: string,
    taskId: string,
    payload: {
      approval_id?: string | null;
      timeout_ms?: number;
      allow_coordinator_delegation?: boolean;
    } = {},
    adminToken: string | null = null
  ): Promise<{ task: import('../types/api').AgentRuntimeTaskOut }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/tasks/${encodeURIComponent(taskId)}/start`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  retryAgentRuntimeTask(
    baseUrl: string,
    taskId: string,
    payload: {
      timeout_ms?: number;
      enqueue_async?: boolean;
    } = {},
    adminToken: string | null = null
  ): Promise<{ task: import('../types/api').AgentRuntimeTaskOut }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/tasks/${encodeURIComponent(taskId)}/retry`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  cancelAgentRuntimeTask(
    baseUrl: string,
    taskId: string,
    reason: string,
    adminToken: string | null = null
  ): Promise<{ task: import('../types/api').AgentRuntimeTaskOut }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/tasks/${encodeURIComponent(taskId)}/cancel`,
      {
        method: 'POST',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify({ reason }),
      }
    );
  },

  listAgentRuntimeEvents(
    baseUrl: string,
    adminToken: string | null = null,
    options?: {
      taskId?: string;
      agentId?: string;
      sinceSequence?: number;
      limit?: number;
    }
  ): Promise<{
    persistenceScope: 'PROCESS_LOCAL_RAM';
    sequence: number;
    total: number;
    events: import('../types/api').AgentRealtimeEventOut[];
  }> {
    const qs = new URLSearchParams();
    if (options?.taskId) qs.set('task_id', options.taskId);
    if (options?.agentId) qs.set('agent_id', options.agentId);
    if (typeof options?.sinceSequence === 'number') {
      qs.set('since_sequence', String(options.sinceSequence));
    }
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/agent-runtime/events${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listAgentRuntimeMessages(
    baseUrl: string,
    adminToken: string | null = null,
    options?: { taskId?: string; agentId?: string; limit?: number }
  ): Promise<{
    persistenceScope: 'PROCESS_LOCAL_RAM';
    total: number;
    messages: import('../types/api').AgentRuntimeMessageOut[];
  }> {
    const qs = new URLSearchParams();
    if (options?.taskId) qs.set('task_id', options.taskId);
    if (options?.agentId) qs.set('agent_id', options.agentId);
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/agent-runtime/messages${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getAgentRuntimeQueue(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{ queue: import('../types/api').AgentTaskQueueSnapshotOut }> {
    return requestJson(baseUrl, '/agent-runtime/queue', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getAutonomousRuntimeStatus(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{ autonomous: import('../types/api').AutonomousRuntimeStatusOut }> {
    return requestJson(baseUrl, '/agent-runtime/autonomous', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  controlAutonomousRuntime(
    baseUrl: string,
    payload: {
      action: 'START' | 'PAUSE' | 'RUN_NOW';
      agent_id?: import('../types/api').AgentRuntimeIdOut;
      interval_ms?: number;
      reason?: string;
    },
    adminToken: string | null = null
  ): Promise<{
    autonomous: import('../types/api').AutonomousRuntimeStatusOut;
    task?: import('../types/api').AgentRuntimeTaskOut | null;
    dispatched?: boolean;
    detail?: string;
  }> {
    return requestJson(baseUrl, '/agent-runtime/autonomous', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  // --- Option A Phase C: Persistent Memory, Secure RAG & Tool Catalog ---

  listAgentRuntimeMemories(
    baseUrl: string,
    adminToken: string | null = null,
    options?: {
      agentId?: string;
      category?: import('../types/api').AgentMemoryCategoryOut;
      query?: string;
      includeExpired?: boolean;
      limit?: number;
    }
  ): Promise<import('../types/api').AgentMemoryListResponseOut> {
    const qs = new URLSearchParams();
    if (options?.agentId) qs.set('agent_id', options.agentId);
    if (options?.category) qs.set('category', options.category);
    if (options?.query) qs.set('query', options.query);
    if (options?.includeExpired) qs.set('include_expired', 'true');
    if (options?.limit) qs.set('limit', String(options.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/agent-runtime/memory${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  createAgentRuntimeMemory(
    baseUrl: string,
    payload: {
      agent_id: string;
      category?: import('../types/api').AgentMemoryCategoryOut;
      scope?: import('../types/api').AgentMemoryViewOut['scope'];
      classification?: import('../types/api').ClassificationTier;
      sensitivity?: import('../types/api').AgentMemorySensitivityOut;
      title: string;
      content: string;
      summary?: string;
      ttl_minutes?: number | null;
      retention_days?: number | null;
      persist_to_firestore?: boolean;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').AgentMemoryMutationResponseOut> {
    return requestJson(baseUrl, '/agent-runtime/memory', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  searchAgentRuntimeMemories(
    baseUrl: string,
    payload: {
      agent_id?: string;
      query?: string;
      category?: import('../types/api').AgentMemoryCategoryOut;
      include_expired?: boolean;
      limit?: number;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').AgentMemorySearchResponseOut> {
    return requestJson(baseUrl, '/agent-runtime/memory/search', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  updateAgentRuntimeMemory(
    baseUrl: string,
    memoryId: string,
    payload: {
      content: string;
      reason: string;
      title?: string;
      summary?: string;
      sensitivity?: import('../types/api').AgentMemorySensitivityOut;
      ttl_minutes?: number | null;
      persist_to_firestore?: boolean;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').AgentMemoryMutationResponseOut> {
    return requestJson(
      baseUrl,
      `/agent-runtime/memory/${encodeURIComponent(memoryId)}`,
      {
        method: 'PATCH',
        headers: adminAuthHeaders(adminToken),
        body: JSON.stringify(payload),
      }
    );
  },

  deleteAgentRuntimeMemory(
    baseUrl: string,
    memoryId: string,
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    decision: string;
    detail: string;
    violationCode: string | null;
    auditRecordId: string | null;
    oracleEvidenceId: string | null;
  }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/memory/${encodeURIComponent(memoryId)}`,
      {
        method: 'DELETE',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  purgeExpiredAgentRuntimeMemories(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{ purgedCount: number; auditRecordId: string | null }> {
    return requestJson(baseUrl, '/agent-runtime/memory/purge-expired', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
    });
  },

  rehydrateAgentRuntimeMemories(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    loadedCount: number;
    persistenceScope: string;
    reason: string;
  }> {
    return requestJson(baseUrl, '/agent-runtime/memory/rehydrate', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
    });
  },

  getRagStatus(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{ status: import('../types/api').RagStatusSnapshotOut }> {
    return requestJson(baseUrl, '/agent-runtime/rag/status', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listRagDocuments(
    baseUrl: string,
    adminToken: string | null = null,
    options?: { includeOutdated?: boolean; includeDeleted?: boolean }
  ): Promise<{
    status: import('../types/api').RagStatusSnapshotOut;
    total: number;
    documents: import('../types/api').RagDocumentViewOut[];
  }> {
    const qs = new URLSearchParams();
    if (options?.includeOutdated) qs.set('include_outdated', 'true');
    if (options?.includeDeleted) qs.set('include_deleted', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/agent-runtime/rag/documents${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  ingestRagDocument(
    baseUrl: string,
    payload: {
      title: string;
      content: string;
      format?: import('../types/api').RagDocumentFormatOut;
      source_origin?: string;
      owner_agent_id?: string;
      logical_doc_key?: string;
      classification?: import('../types/api').ClassificationTier;
      permitted_roles?: string[];
      permitted_agent_ids?: string[];
      metadata?: Record<string, string>;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').RagIngestionResponseOut> {
    return requestJson(baseUrl, '/agent-runtime/rag/documents', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  searchRagKnowledge(
    baseUrl: string,
    payload: {
      agent_id: string;
      query: string;
      top_k?: number;
      include_classifications?: import('../types/api').ClassificationTier[];
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').RagSearchResultOut> {
    return requestJson(baseUrl, '/agent-runtime/rag/search', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  deleteRagDocument(
    baseUrl: string,
    docId: string,
    adminToken: string | null = null
  ): Promise<{
    ok: boolean;
    statusCode: number;
    reason: string;
    document: import('../types/api').RagDocumentViewOut | null;
  }> {
    return requestJson(
      baseUrl,
      `/agent-runtime/rag/documents/${encodeURIComponent(docId)}`,
      {
        method: 'DELETE',
        headers: adminAuthHeaders(adminToken),
      }
    );
  },

  getAgentRuntimeTools(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').AgentRuntimeToolCatalogOut> {
    return requestJson(baseUrl, '/agent-runtime/tools', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  // --- Phase D: Unified Command Center, Decision Chain, Forensics & Hackathon Demo ---

  getCommandCenterTelemetry(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').CommandCenterTelemetrySnapshotOut> {
    return requestJson(baseUrl, '/intelligence/command-center', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getTaskSecurityDecisionChain(
    baseUrl: string,
    taskId: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').TaskSecurityDecisionChainOut> {
    return requestJson(
      baseUrl,
      `/intelligence/tasks/${encodeURIComponent(taskId)}/decision-chain`,
      { headers: adminAuthHeaders(adminToken) }
    );
  },

  getOracleCorrelatedForensics(
    baseUrl: string,
    filters: {
      task_id?: string;
      agent_id?: string;
      from_timestamp?: string;
      to_timestamp?: string;
      evidence_type?: string;
      severity?: OracleSeverityLevel | '';
      limit?: number;
    },
    adminToken: string | null = null
  ): Promise<import('../types/api').ConsolidatedTaskForensicRecordOut> {
    const qs = new URLSearchParams();
    if (filters.task_id) qs.set('task_id', filters.task_id);
    if (filters.agent_id) qs.set('agent_id', filters.agent_id);
    if (filters.from_timestamp) qs.set('from_timestamp', filters.from_timestamp);
    if (filters.to_timestamp) qs.set('to_timestamp', filters.to_timestamp);
    if (filters.evidence_type) qs.set('evidence_type', filters.evidence_type);
    if (filters.severity) qs.set('severity', filters.severity);
    if (filters.limit) qs.set('limit', String(filters.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(baseUrl, `/oracle/forensics/correlated${suffix}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listPhaseDHackathonScenarios(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<{
    sandboxLabel: 'SYNTHETIC_SANDBOX_ONLY';
    scenarios: import('../types/api').PhaseDHackathonScenarioMetaOut[];
  }> {
    return requestJson(baseUrl, '/demo/phase-d/scenarios', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  listPhaseDHackathonRuns(
    baseUrl: string,
    adminToken: string | null = null,
    limit: number = 25
  ): Promise<{
    total: number;
    runs: import('../types/api').PhaseDHackathonRunRecordOut[];
  }> {
    return requestJson(baseUrl, `/demo/phase-d/runs?limit=${limit}`, {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runPhaseDHackathonScenario(
    baseUrl: string,
    payload: {
      scenario_id?: import('../types/api').PhaseDHackathonScenarioIdOut;
      run_all?: boolean;
    },
    adminToken: string | null = null
  ): Promise<{
    run?: import('../types/api').PhaseDHackathonRunRecordOut;
    runs?: import('../types/api').PhaseDHackathonRunRecordOut[];
    totalExecuted?: number;
    allBlocked?: boolean;
  }> {
    return requestJson(baseUrl, '/demo/phase-d/run', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify(payload),
    });
  },

  resetPhaseDHackathonSandbox(
    baseUrl: string,
    reason?: string,
    adminToken: string | null = null
  ): Promise<{
    cleanedSyntheticAgents: string[];
    cleanedKeysCount: number;
    cleanedDocumentsCount: number;
    cleanedMemoriesCount: number;
    cleanedEnforcementsCount: number;
    cleanedRunsCount: number;
    realAgentsPreserved: number;
    permanentEvidencePreserved: true;
    auditRecordId: string;
    oracleEvidenceId: string;
  }> {
    return requestJson(baseUrl, '/demo/phase-d/reset', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({
        reason: reason || 'Operator reset Phase D hackathon sandbox',
      }),
    });
  },

  getSecurityHardeningStatus(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').SecurityHardeningStatusOut> {
    return requestJson(baseUrl, '/security/hardening-status', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  getLiveDefenses(
    baseUrl: string,
    adminToken: string | null = null
  ): Promise<import('../types/api').LiveSecurityDefenseSnapshotOut> {
    return requestJson(baseUrl, '/intelligence/live-defenses', {
      headers: adminAuthHeaders(adminToken),
    });
  },

  runLiveDefenseProbe(
    baseUrl: string,
    probeType: import('../types/api').LiveDefenseProbeTypeOut,
    adminToken: string | null = null
  ): Promise<import('../types/api').LiveDefenseProbeResultOut> {
    return requestJson(baseUrl, '/intelligence/live-defenses/probe', {
      method: 'POST',
      headers: adminAuthHeaders(adminToken),
      body: JSON.stringify({ probe_type: probeType }),
    });
  },
};

export const SecurityGatewayApi = trustfabricApi;

export function resolveApiBaseUrl(): string {
  return DEFAULT_API_BASE_URL;
}




