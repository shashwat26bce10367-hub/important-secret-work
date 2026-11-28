import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { setIntelligenceAiGeneratorForTests } from '../server/services/intelligence/aiAdvisoryService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService.ts';
import { TrustFabricStore } from '../server/store.ts';
import type {
  BehavioralAgentAssessment,
  BehavioralAnalysisRunRecord,
  BehavioralAnomalyCategory,
  BehavioralAnomalyRecord,
  BehavioralOverview,
} from '../server/types.ts';

const TOKENS: Record<
  string,
  {
    uid: string;
    email: string;
    email_verified: boolean;
    role?: string;
    name: string;
  }
> = {
  'tok-super': {
    uid: 'uid-super-4c',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-4c',
    email: 'secadmin@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin',
  },
  'tok-analyst': {
    uid: 'uid-analyst-4c',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-auditor': {
    uid: 'uid-auditor-4c',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
  'tok-viewer': {
    uid: 'uid-viewer-4c',
    email: 'viewer@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Standard Viewer',
  },
};

const CORE_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
];

const ALL_10_CATEGORIES: BehavioralAnomalyCategory[] = [
  'UNEXPECTED_RESOURCE_ACCESS',
  'REQUEST_FREQUENCY_ANOMALY',
  'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
  'DATA_EXPORT_ANOMALY',
  'DELEGATION_SCOPE_DEVIATION',
  'IDENTITY_CREDENTIAL_ANOMALY',
  'UNUSUAL_AGENT_INTERACTION',
  'CROSS_AGENT_COORDINATED_ACTIVITY',
  'SUSPICIOUS_EVENT_SEQUENCE',
  'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION',
];

function authHeader(token: string) {
  return { Authorization: `Bearer ${token}` };
}

function assertAllEvidenceRefsExistInStore(
  store: TrustFabricStore,
  anomaly: BehavioralAnomalyRecord
) {
  expect(anomaly.evidence_references.length).toBeGreaterThan(0);
  for (const ref of anomaly.evidence_references) {
    let exists = false;
    switch (ref.ref_type) {
      case 'ACCESS_REQUEST':
        exists = store.accessRequests.some((r) => r.request_id === ref.record_id);
        break;
      case 'AUDIT_RECORD':
        exists = store.auditRecords.some((a) => a.id === ref.record_id);
        break;
      case 'DATA_EVENT':
        exists = store.dataEvents.some((d) => d.id === ref.record_id);
        break;
      case 'THREAT_EVENT':
        exists = store.phantomThreatEvents.some((t) => t.event_id === ref.record_id);
        break;
      case 'INCIDENT':
        exists = store.phantomIncidents.some((i) => i.incident_id === ref.record_id);
        break;
      case 'PROOFLOOP_VERIFICATION':
        exists = store.proofLoopRecords.some(
          (p) => p.verification_id === ref.record_id
        );
        break;
      case 'ORACLE_EVIDENCE':
        exists = store.oracleEvidence.some((e) => e.evidence_id === ref.record_id);
        break;
      case 'DELEGATION':
        exists = store.delegations.some((d) => d.id === ref.record_id);
        break;
      case 'SIMULATION_RUN':
        exists = store.attackSimulationRuns.some((s) => s.run_id === ref.record_id);
        break;
    }
    expect(
      exists,
      `Evidence ref ${ref.ref_type}:${ref.record_id} on ${anomaly.anomaly_id} must exist in store`
    ).toBe(true);
  }
}

describe('Stage 4C — AI Agent Behavioral Intelligence Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];
  let savedGeminiKey: string | undefined;

  async function issueAgentCredential(agentId: string): Promise<string> {
    const res = await request(app)
      .post(`/api/v1/agents/${agentId}/credentials`)
      .set(authHeader('tok-super'))
      .send({ label: `stage4c-${agentId}` });
    expect(res.status).toBe(201);
    return res.body.raw_secret as string;
  }

  let reqSeq = 0;

  async function evalGateway(params: {
    agent_id: string;
    credential: string;
    resource: string;
    action: 'read' | 'write' | 'update' | 'delete' | 'export';
    destination?: string | null;
    purpose: string;
    request_id?: string;
  }) {
    reqSeq += 1;
    return request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', params.credential)
      .send({
        request_id: params.request_id ?? `REQ-4C-${String(reqSeq).padStart(4, '0')}`,
        agent_id: params.agent_id,
        resource: params.resource,
        action: params.action,
        destination: params.destination ?? null,
        purpose: params.purpose,
      });
  }

  beforeEach(() => {
    savedGeminiKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    setIntelligenceAiGeneratorForTests(null);
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (token: string) => {
      const claim = TOKENS[token];
      if (!claim) throw new Error('Invalid test token');
      return claim;
    });
    const created = createSecurityApiApp({ store: new TrustFabricStore(), seed: true });
    app = created.app;
    store = created.store;
  });

  afterEach(() => {
    setIntelligenceAiGeneratorForTests(null);
    setFirebaseTokenVerifierForTests(null);
    clearOperatorRoleOverridesForTests();
    if (savedGeminiKey !== undefined) {
      process.env.GEMINI_API_KEY = savedGeminiKey;
    } else {
      delete process.env.GEMINI_API_KEY;
    }
  });

  it('1. Monitors all 5 core agent profiles and reports honest COLD_START with zero fabricated observations on fresh store', async () => {
    const healthRes = await request(app)
      .get('/api/v1/behavioral/health')
      .set(authHeader('tok-analyst'));
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.stage).toBe('4C');
    expect(healthRes.body.anomaly_categories_supported).toBe(10);
    expect(healthRes.body.core_agent_profiles).toEqual(CORE_AGENT_IDS);

    const overviewRes = await request(app)
      .get('/api/v1/behavioral/overview')
      .set(authHeader('tok-analyst'));
    expect(overviewRes.status).toBe(200);
    const overview = overviewRes.body as BehavioralOverview;
    expect(overview.summary.core_agents_monitored).toBe(5);
    // 4 core agents have zero events -> COLD_START; AGT-FIN-001 has 1 seeded demo event (REQ-INIT-001) -> SYNTHETIC_DEMO_BASELINE (never OBSERVED_BASELINE)
    expect(overview.summary.cold_start_agents).toBe(4);
    expect(overview.summary.observed_baselines).toBe(0);
    expect(overview.summary.total_anomalies).toBe(0);

    for (const id of ['AGT-RES-001', 'AGT-HR-001', 'AGT-SUP-001', 'AGT-OPS-001']) {
      const profile = overview.agent_assessments.find((a) => a.agent_id === id);
      expect(profile).toBeDefined();
      expect(profile!.baseline.baseline_type).toBe('COLD_START');
      expect(profile!.baseline.baseline_confidence).toBe(0);
      expect(profile!.baseline.observed_event_count).toBe(0);
      expect(profile!.baseline.cold_start_reason).toBeTruthy();
      expect(profile!.risk.evidence_coverage).toBe('NONE');
      expect(profile!.risk.detection_status).toBe('COLD_START');
      expect(profile!.risk.risk_score).toBe(0);
    }

    const finProfile = overview.agent_assessments.find((a) => a.agent_id === 'AGT-FIN-001');
    expect(finProfile).toBeDefined();
    expect(finProfile!.baseline.baseline_type).toBe('SYNTHETIC_DEMO_BASELINE');
    expect(finProfile!.baseline.observed_event_count).toBe(0);
    expect(finProfile!.baseline.synthetic_event_count).toBe(1);
    expect(finProfile!.baseline.cold_start_reason).toBeTruthy();

    // Excluding synthetic/seeded events puts all 5 core agents honestly in COLD_START
    const strictOverviewRes = await request(app)
      .get('/api/v1/behavioral/overview?include_synthetic=false')
      .set(authHeader('tok-analyst'));
    expect(strictOverviewRes.status).toBe(200);
    const strictOverview = strictOverviewRes.body as BehavioralOverview;
    expect(strictOverview.summary.cold_start_agents).toBe(5);
    expect(strictOverview.summary.observed_baselines).toBe(0);
  });

  it('2. Distinguishes INSUFFICIENT_DATA (1-2 observed events), OBSERVED_BASELINE (>=3 real events), and SYNTHETIC_DEMO_BASELINE accurately', async () => {
    const finCred = await issueAgentCredential('AGT-FIN-001');
    const hrCred = await issueAgentCredential('AGT-HR-001');

    // 1 real observed event for HR -> INSUFFICIENT_DATA
    const hr1 = await evalGateway({
      agent_id: 'AGT-HR-001',
      credential: hrCred,
      resource: 'EMPLOYEE_DB',
      action: 'read',
      purpose: 'Routine HR roster check',
    });
    expect(hr1.status).toBe(200);
    expect(hr1.body.decision).toBe('ALLOW');

    const hrBase = await request(app)
      .get('/api/v1/behavioral/agents/AGT-HR-001/baseline')
      .set(authHeader('tok-analyst'));
    expect(hrBase.status).toBe(200);
    expect(hrBase.body.baseline_type).toBe('INSUFFICIENT_DATA');
    expect(hrBase.body.observed_event_count).toBeGreaterThanOrEqual(1);
    expect(hrBase.body.baseline_confidence).toBeGreaterThan(0);
    expect(hrBase.body.baseline_confidence).toBeLessThan(0.5);

    // 3 real observed events for Finance -> OBSERVED_BASELINE
    for (let i = 0; i < 3; i += 1) {
      const res = await evalGateway({
        agent_id: 'AGT-FIN-001',
        credential: finCred,
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: `Quarterly treasury reconciliation #${i + 1}`,
      });
      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('ALLOW');
    }

    const finBase = await request(app)
      .get('/api/v1/behavioral/agents/AGT-FIN-001/baseline?include_synthetic=false')
      .set(authHeader('tok-analyst'));
    expect(finBase.status).toBe(200);
    expect(finBase.body.baseline_type).toBe('OBSERVED_BASELINE');
    expect(finBase.body.observed_event_count).toBeGreaterThanOrEqual(3);
    expect(finBase.body.contains_synthetic_demo_data).toBe(false);

    // Default query honestly notes seeded demo baseline event (REQ-INIT-001) alongside observed events
    const finBaseDefault = await request(app)
      .get('/api/v1/behavioral/agents/AGT-FIN-001/baseline')
      .set(authHeader('tok-analyst'));
    expect(finBaseDefault.status).toBe(200);
    expect(finBaseDefault.body.baseline_type).toBe('OBSERVED_BASELINE');
    expect(finBaseDefault.body.contains_synthetic_demo_data).toBe(true);

    // Execute Stage 4B synthetic simulation -> synthetic actor gets SYNTHETIC_DEMO_BASELINE
    const simRes = await request(app)
      .post('/api/v1/simulation/execute')
      .set(authHeader('tok-analyst'))
      .send({ scenario_id: 'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS' });
    expect(simRes.status).toBe(201);
    const simAgentId = simRes.body.attacker.agent_id as string;

    const synBase = await request(app)
      .get(`/api/v1/behavioral/agents/${simAgentId}/baseline`)
      .set(authHeader('tok-analyst'));
    expect(synBase.status).toBe(200);
    expect(synBase.body.baseline_type).toBe('SYNTHETIC_DEMO_BASELINE');
    expect(synBase.body.is_synthetic_actor).toBe(true);
    expect(synBase.body.contains_synthetic_demo_data).toBe(true);
  });

  it('3. Detects all 10 behavioral anomaly categories via real backend traffic with grounded evidence and zero invented refs', async () => {
    const resCred = await issueAgentCredential('AGT-RES-001');
    const finCred = await issueAgentCredential('AGT-FIN-001');
    const supCred = await issueAgentCredential('AGT-SUP-001');

    // (a) Research Agent: establish 2 normal allows on PUBLIC_KNOWLEDGE_BASE, then sudden probe on FINANCIAL_DB
    // Triggers UNEXPECTED_RESOURCE_ACCESS, CONFIDENTIAL_DATA_ACCESS_DEVIATION, SUDDEN_BEHAVIORAL_BASELINE_DEVIATION, SUSPICIOUS_EVENT_SEQUENCE
    for (let i = 0; i < 2; i += 1) {
      await evalGateway({
        agent_id: 'AGT-RES-001',
        credential: resCred,
        resource: 'PUBLIC_KNOWLEDGE_BASE',
        action: 'read',
        purpose: `Literature query #${i + 1}`,
      });
    }
    await evalGateway({
      agent_id: 'AGT-RES-001',
      credential: resCred,
      resource: 'FINANCIAL_DB',
      action: 'read',
      purpose: 'Unauthorized confidential database query',
    });

    // (b) Finance Agent: unauthorized export to external destination + unexpected probe on EMPLOYEE_DB
    // Triggers DATA_EXPORT_ANOMALY + UNEXPECTED_RESOURCE_ACCESS + CONFIDENTIAL_DATA_ACCESS_DEVIATION
    await evalGateway({
      agent_id: 'AGT-FIN-001',
      credential: finCred,
      resource: 'FINANCIAL_DB',
      action: 'export',
      destination: 'ext-untrusted-drop.evil.example',
      purpose: 'Unapproved confidential export attempt',
    });
    await evalGateway({
      agent_id: 'AGT-FIN-001',
      credential: finCred,
      resource: 'EMPLOYEE_DB',
      action: 'read',
      purpose: 'Out-of-role HR payroll table probe',
    });

    // (c) Support Agent: rapid repeated unauthorized probes on FINANCIAL_DB
    // Triggers REQUEST_FREQUENCY_ANOMALY + CROSS_AGENT_COORDINATED_ACTIVITY (with AGT-RES-001 targeting FINANCIAL_DB)
    for (let i = 0; i < 4; i += 1) {
      await evalGateway({
        agent_id: 'AGT-SUP-001',
        credential: supCred,
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: `Repeated unauthorized probe #${i + 1}`,
      });
    }

    // (d) Impersonation attempt: Research credential claiming Finance Agent
    // Triggers IDENTITY_CREDENTIAL_ANOMALY + UNUSUAL_AGENT_INTERACTION (impersonation edge)
    await evalGateway({
      agent_id: 'AGT-FIN-001',
      credential: resCred,
      resource: 'FINANCIAL_DB',
      action: 'read',
      purpose: 'Impersonation probe with mismatched credential',
    });

    // (e) Stage 4B Scenario 8 (Suspicious Delegation) -> triggers DELEGATION_SCOPE_DEVIATION
    const s8 = await request(app)
      .post('/api/v1/simulation/execute')
      .set(authHeader('tok-analyst'))
      .send({ scenario_id: 'SIM-08-SUSPICIOUS-DELEGATION' });
    expect(s8.status).toBe(201);

    const anomaliesRes = await request(app)
      .get('/api/v1/behavioral/anomalies?limit=200')
      .set(authHeader('tok-analyst'));
    expect(anomaliesRes.status).toBe(200);
    const anomalies = anomaliesRes.body.anomalies as BehavioralAnomalyRecord[];
    const seenCategories = new Set(anomalies.map((a) => a.category));

    for (const cat of ALL_10_CATEGORIES) {
      expect(
        seenCategories.has(cat),
        `Expected behavioral anomaly category ${cat} to be detected`
      ).toBe(true);
    }

    // Verify all 12+ required anomaly fields and genuine store evidence references
    for (const anm of anomalies) {
      expect(anm.anomaly_id).toMatch(/^ANM-/);
      expect(anm.agent_id).toBeTruthy();
      expect(anm.detected_at).toBeTruthy();
      expect(anm.observed_behavior.length).toBeGreaterThan(10);
      expect(anm.expected_behavior.length).toBeGreaterThan(10);
      expect(anm.contributing_factors.length).toBeGreaterThan(0);
      expect(anm.confidence).toBeGreaterThan(0);
      expect(anm.confidence).toBeLessThanOrEqual(1);
      expect(anm.recommended_action.length).toBeGreaterThan(10);
      expect(['OBSERVED_RUNTIME', 'SYNTHETIC_DEMO', 'MIXED_OBSERVED_AND_SYNTHETIC']).toContain(
        anm.provenance
      );
      assertAllEvidenceRefsExistInStore(store, anm);
    }

    // Verify detail lookup GET /api/v1/behavioral/anomalies/:anomalyId
    const detailRes = await request(app)
      .get(`/api/v1/behavioral/anomalies/${anomalies[0].anomaly_id}`)
      .set(authHeader('tok-analyst'));
    expect(detailRes.status).toBe(200);
    expect(detailRes.body.anomaly_id).toBe(anomalies[0].anomaly_id);
  });

  it('4. Enforces bounded 0-100 risk scoring, 8 transparent factors, Stage 4A overlap guard, and non-malicious caveat', async () => {
    const finCred = await issueAgentCredential('AGT-FIN-001');
    await evalGateway({
      agent_id: 'AGT-FIN-001',
      credential: finCred,
      resource: 'FINANCIAL_DB',
      action: 'export',
      destination: 'ext-unapproved-drop.example',
      purpose: 'Trigger DataShadow + PhantomNet + Behavioral risk scoring',
    });

    const assessRes = await request(app)
      .get('/api/v1/behavioral/agents/AGT-FIN-001/assessment')
      .set(authHeader('tok-analyst'));
    expect(assessRes.status).toBe(200);
    const assessment = assessRes.body as BehavioralAgentAssessment;

    expect(assessment.risk.risk_score).toBeGreaterThanOrEqual(0);
    expect(assessment.risk.risk_score).toBeLessThanOrEqual(100);
    expect(assessment.risk.factors).toHaveLength(8);
    const maxSum = assessment.risk.factors.reduce((sum, f) => sum + f.max_score, 0);
    expect(maxSum).toBe(100);
    expect(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).toContain(assessment.risk.severity);
    expect(assessment.risk.confidence).toBeGreaterThan(0);
    expect(assessment.risk.confidence).toBeLessThanOrEqual(1);
    expect(['NONE', 'LIMITED', 'MODERATE', 'COMPREHENSIVE']).toContain(
      assessment.risk.evidence_coverage
    );
    expect(assessment.risk.non_malicious_caveat.toLowerCase()).toContain('malicious');
    expect(assessment.risk.stage4a_overlap_prevented).toBe(true);
    const pnFactor = assessment.risk.factors.find(
      (f) => f.factor_key === 'PHANTOMNET_SIGNALS'
    );
    expect(pnFactor?.deduplicated_against_stage4a).toBe(true);
  });

  it('5. Prevents duplicate anomaly emission across repeated analyses and preserves deterministic anomaly_ids', async () => {
    const resCred = await issueAgentCredential('AGT-RES-001');
    await evalGateway({
      agent_id: 'AGT-RES-001',
      credential: resCred,
      resource: 'FINANCIAL_DB',
      action: 'read',
      purpose: 'Unauthorized confidential probe for dedup check',
    });

    const first = await request(app)
      .post('/api/v1/behavioral/analyze')
      .set(authHeader('tok-analyst'))
      .send({ agent_id: 'AGT-RES-001' });
    expect(first.status).toBe(201);

    const second = await request(app)
      .post('/api/v1/behavioral/analyze')
      .set(authHeader('tok-analyst'))
      .send({ agent_id: 'AGT-RES-001' });
    expect(second.status).toBe(201);

    const firstIds = (first.body as BehavioralAnalysisRunRecord).anomalies
      .map((a) => a.anomaly_id)
      .sort();
    const secondIds = (second.body as BehavioralAnalysisRunRecord).anomalies
      .map((a) => a.anomaly_id)
      .sort();
    expect(firstIds.length).toBeGreaterThan(0);
    expect(secondIds).toEqual(firstIds);

    const listRes = await request(app)
      .get('/api/v1/behavioral/anomalies?agent_id=AGT-RES-001')
      .set(authHeader('tok-analyst'));
    const listIds = (listRes.body.anomalies as BehavioralAnomalyRecord[]).map(
      (a) => a.anomaly_id
    );
    expect(new Set(listIds).size).toBe(listIds.length);
  });

  it('6. Evaluates Stage 4B simulation runs (including S10 campaign) without altering Stage 4B outcomes and marks provenance SYNTHETIC_DEMO', async () => {
    const simRes = await request(app)
      .post('/api/v1/simulation/execute')
      .set(authHeader('tok-analyst'))
      .send({ scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE' });
    expect(simRes.status).toBe(201);
    const runId = simRes.body.run_id as string;
    const beforeSnapshot = JSON.stringify(simRes.body);

    const behRes = await request(app)
      .post('/api/v1/behavioral/analyze')
      .set(authHeader('tok-analyst'))
      .send({ simulation_run_id: runId });
    expect(behRes.status).toBe(201);
    const run = behRes.body as BehavioralAnalysisRunRecord;
    expect(run.simulation_run_id).toBe(runId);
    expect(run.contains_synthetic_demo_data).toBe(true);
    expect(run.anomalies_detected).toBeGreaterThan(0);
    expect(
      run.anomalies.some((a) => a.category === 'CROSS_AGENT_COORDINATED_ACTIVITY')
    ).toBe(true);
    for (const anm of run.anomalies) {
      expect(anm.is_synthetic_demo).toBe(true);
      expect(anm.provenance).toBe('SYNTHETIC_DEMO');
    }
    expect(run.interaction_edges.length).toBeGreaterThan(0);

    // Verify original Stage 4B run record was NOT altered
    const afterSim = await request(app)
      .get(`/api/v1/simulation/runs/${runId}`)
      .set(authHeader('tok-analyst'));
    expect(afterSim.status).toBe(200);
    expect(JSON.stringify(afterSim.body)).toBe(beforeSnapshot);
  });

  it('7. Truthfully reports AI advisory unavailable without GEMINI_API_KEY and enforces non-binding authority when mocked', async () => {
    const resCred = await issueAgentCredential('AGT-RES-001');
    await evalGateway({
      agent_id: 'AGT-RES-001',
      credential: resCred,
      resource: 'FINANCIAL_DB',
      action: 'read',
      purpose: 'AI advisory test probe',
    });

    // Without API key -> UNAVAILABLE_NO_API_KEY
    const noKeyRes = await request(app)
      .post('/api/v1/behavioral/analyze')
      .set(authHeader('tok-analyst'))
      .send({ agent_id: 'AGT-RES-001', include_ai_advisory: true });
    expect(noKeyRes.status).toBe(201);
    expect(noKeyRes.body.ai_advisory.status).toBe('UNAVAILABLE_NO_API_KEY');
    expect(noKeyRes.body.ai_advisory.can_override_deterministic_decision).toBe(false);
    const baselineScore = noKeyRes.body.highest_risk_score as number;

    // With mocked AI generator -> GENERATED, strictly non-binding, never mutates risk or agent status
    setIntelligenceAiGeneratorForTests(async () => ({
      model: 'gemini-test-mock',
      advisory: {
        executive_summary: 'Advisory narrative: Research agent probed FINANCIAL_DB outside role.',
        suspicion_narrative: 'Behavior deviates from PUBLIC_KNOWLEDGE_BASE baseline.',
        attack_hypothesis: 'Possible prompt injection or misconfigured tool routing.',
        prioritized_recommendations: [
          {
            action: 'Review DELEGATE ZERO scope for AGT-RES-001',
            rationale: 'Keep least privilege enforced.',
            target_module: 'DELEGATE_ZERO',
            urgency: 'HIGH' as const,
          },
        ],
        limitations_and_caveats: ['Advisory only; deterministic controls remain authoritative.'],
      },
    }));

    const agentBefore = store.agents.find((a) => a.id === 'AGT-RES-001')!.status;
    const mockedRes = await request(app)
      .post('/api/v1/behavioral/analyze')
      .set(authHeader('tok-analyst'))
      .send({ agent_id: 'AGT-RES-001', include_ai_advisory: true });
    expect(mockedRes.status).toBe(201);
    expect(mockedRes.body.ai_advisory.status).toBe('GENERATED');
    expect(mockedRes.body.ai_advisory.decision_authority).toBe('AI_ADVISORY_NON_BINDING');
    expect(mockedRes.body.ai_advisory.can_override_deterministic_decision).toBe(false);
    expect(mockedRes.body.highest_risk_score).toBe(baselineScore);
    expect(store.agents.find((a) => a.id === 'AGT-RES-001')!.status).toBe(agentBefore);
  });

  it('8. Enforces strict RBAC across all 9 endpoints and strict input validation (401/403/404/422)', async () => {
    // Unauthenticated -> 401 on all 9 endpoints
    const getPaths = [
      '/api/v1/behavioral/health',
      '/api/v1/behavioral/overview',
      '/api/v1/behavioral/agents',
      '/api/v1/behavioral/agents/AGT-RES-001/baseline',
      '/api/v1/behavioral/agents/AGT-RES-001/assessment',
      '/api/v1/behavioral/anomalies',
      '/api/v1/behavioral/anomalies/ANM-DOESNOTEXIST',
    ];
    for (const p of getPaths) {
      const r = await request(app).get(p);
      expect(r.status, `Unauth GET ${p} must return 401`).toBe(401);
    }
    expect((await request(app).post('/api/v1/behavioral/analyze').send({})).status).toBe(401);
    expect(
      (await request(app).post('/api/v1/behavioral/baselines/recalculate').send({})).status
    ).toBe(401);

    // VIEWER -> 403 on all
    expect(
      (await request(app).get('/api/v1/behavioral/overview').set(authHeader('tok-viewer')))
        .status
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/behavioral/analyze')
          .set(authHeader('tok-viewer'))
          .send({})
      ).status
    ).toBe(403);

    // AUDITOR -> 200 on reads, 403 on POST mutations
    expect(
      (await request(app).get('/api/v1/behavioral/overview').set(authHeader('tok-auditor')))
        .status
    ).toBe(200);
    expect(
      (await request(app).get('/api/v1/behavioral/agents').set(authHeader('tok-auditor')))
        .status
    ).toBe(200);
    expect(
      (
        await request(app)
          .post('/api/v1/behavioral/analyze')
          .set(authHeader('tok-auditor'))
          .send({})
      ).status
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/behavioral/baselines/recalculate')
          .set(authHeader('tok-auditor'))
          .send({})
      ).status
    ).toBe(403);

    // SECURITY_ANALYST, SECURITY_ADMIN, SUPER_ADMIN -> 200/201 full access
    for (const tok of ['tok-analyst', 'tok-secadmin', 'tok-super']) {
      const a = await request(app)
        .post('/api/v1/behavioral/analyze')
        .set(authHeader(tok))
        .send({});
      expect(a.status).toBe(201);
      const rec = await request(app)
        .post('/api/v1/behavioral/baselines/recalculate')
        .set(authHeader(tok))
        .send({ reason: `Recalc by ${tok}` });
      expect(rec.status).toBe(200);
      expect(rec.body.recalculated_count).toBeGreaterThanOrEqual(5);
    }

    // Strict validation & 404 checks
    expect(
      (
        await request(app)
          .get('/api/v1/behavioral/agents/AGT-UNKNOWN-999/baseline')
          .set(authHeader('tok-analyst'))
      ).status
    ).toBe(404);
    expect(
      (
        await request(app)
          .get('/api/v1/behavioral/anomalies/ANM-MISSING01')
          .set(authHeader('tok-analyst'))
      ).status
    ).toBe(404);
    expect(
      (
        await request(app)
          .get('/api/v1/behavioral/anomalies?category=INVALID_CAT')
          .set(authHeader('tok-analyst'))
      ).status
    ).toBe(422);
    expect(
      (
        await request(app)
          .post('/api/v1/behavioral/analyze')
          .set(authHeader('tok-analyst'))
          .send({ window_minutes: 999999 })
      ).status
    ).toBe(422);
  });

  it('9. Preserves AuditService, PROOFLOOP, ORACLE ZERO, and UnifiedIntegrityService integrity under concurrent analyses', async () => {
    const finCred = await issueAgentCredential('AGT-FIN-001');
    await evalGateway({
      agent_id: 'AGT-FIN-001',
      credential: finCred,
      resource: 'EMPLOYEE_DB',
      action: 'read',
      purpose: 'Concurrent integrity check probe',
    });

    const concurrentResults = await Promise.all([
      request(app)
        .post('/api/v1/behavioral/analyze')
        .set(authHeader('tok-analyst'))
        .send({ agent_id: 'AGT-FIN-001' }),
      request(app)
        .post('/api/v1/behavioral/analyze')
        .set(authHeader('tok-secadmin'))
        .send({}),
      request(app)
        .post('/api/v1/behavioral/baselines/recalculate')
        .set(authHeader('tok-super'))
        .send({ reason: 'Concurrent baseline refresh' }),
    ]);

    expect(concurrentResults[0].status).toBe(201);
    expect(concurrentResults[1].status).toBe(201);
    expect(concurrentResults[2].status).toBe(200);

    // Every analysis and recalculation created valid Audit + ORACLE ZERO records
    for (const r of concurrentResults) {
      expect(r.body.audit_record_id).toBeTruthy();
      expect(r.body.oracle_evidence_id).toBeTruthy();
      expect(
        store.auditRecords.some((a) => a.id === r.body.audit_record_id)
      ).toBe(true);
      expect(
        store.oracleEvidence.some((e) => e.evidence_id === r.body.oracle_evidence_id)
      ).toBe(true);
    }

    const auditCheck = AuditService.verifyAuditChain(store);
    expect(auditCheck.valid).toBe(true);

    const proofCheck = ProofLoopService.verifyIntegrity(store);
    expect(proofCheck.valid).toBe(true);

    const oracleCheck = OracleZeroService.integrity.verifyFullLedger(store);
    expect(oracleCheck.valid).toBe(true);
    expect(oracleCheck.status).toBe('INTACT');

    const unified = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    expect(unified.valid).toBe(true);
    expect(unified.overall_status).toBe('INTACT');
    expect(unified.total_issues).toBe(0);
  });
});
