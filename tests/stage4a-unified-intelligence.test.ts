import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { SecurityGatewayEngine } from '../server/services/gatewayEngine.ts';
import { setIntelligenceAiGeneratorForTests } from '../server/services/intelligence/aiAdvisoryService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService.ts';
import { TrustFabricStore } from '../server/store.ts';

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
    uid: 'uid-super-4a',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-4a',
    email: 'secadmin@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin',
  },
  'tok-analyst': {
    uid: 'uid-analyst-4a',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-auditor': {
    uid: 'uid-auditor-4a',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
  'tok-viewer': {
    uid: 'uid-viewer-4a',
    email: 'viewer@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Standard Viewer',
  },
};

describe('Stage 4A — Unified Intelligence Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];
  const originalGeminiKey = process.env.GEMINI_API_KEY;

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setIntelligenceAiGeneratorForTests(null);
    delete process.env.GEMINI_API_KEY;

    setFirebaseTokenVerifierForTests(async (token: string) => {
      const match = TOKENS[token];
      if (!match) {
        throw new Error('Invalid test token');
      }
      return {
        uid: match.uid,
        email: match.email,
        email_verified: match.email_verified,
        name: match.name,
        role: match.role,
      };
    });

    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setIntelligenceAiGeneratorForTests(null);
    clearOperatorRoleOverridesForTests();
    if (originalGeminiKey !== undefined) {
      process.env.GEMINI_API_KEY = originalGeminiKey;
    } else {
      delete process.env.GEMINI_API_KEY;
    }
  });

  function triggerCrossModuleTelemetry() {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001') ?? null;
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001') ?? null;

    // 1. Authorized baseline read (Finance -> FINANCIAL_DB)
    const allowRes = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Stage 4A baseline authorized financial read',
        request_id: 'REQ-4A-ALLOW-01',
      },
      finSecret
    );

    // 2. Repeated unauthorized probing by AGT-RES-001 on FINANCIAL_DB + impersonation
    const probe1 = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Stage 4A unauthorized confidential probe 1',
        request_id: 'REQ-4A-PROBE-01',
      },
      resSecret
    );
    const probe2 = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Stage 4A unauthorized confidential probe 2',
        request_id: 'REQ-4A-PROBE-02',
      },
      resSecret
    );

    // 3. Impersonation attempt: AGT-RES-001 credential claiming AGT-FIN-001
    const imp = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Stage 4A impersonation probe',
        request_id: 'REQ-4A-IMP-01',
      },
      resSecret
    );

    // 4. Unapproved confidential export attempt by AGT-FIN-001
    const exfil = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        purpose: 'Stage 4A unapproved external export attempt',
        request_id: 'REQ-4A-EXFIL-01',
        destination: 'ext-untrusted-drop.evil',
      },
      finSecret
    );

    // 5. Decoy trap contact by AGT-SUP-001
    const decoy = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Stage 4A synthetic decoy access',
        request_id: 'REQ-4A-DECOY-01',
        metadata: { is_demo_data: true },
      },
      supSecret
    );

    return { allowRes, probe1, probe2, imp, exfil, decoy };
  }

  it('1. fails closed (401) for unauthenticated access on all Unified Intelligence endpoints', async () => {
    const checks = [
      request(app).get('/api/v1/intelligence/health'),
      request(app).get('/api/v1/intelligence/events'),
      request(app).get('/api/v1/intelligence/overview'),
      request(app).get('/api/v1/intelligence/agents/AGT-FIN-001/assessment'),
      request(app).get('/api/v1/intelligence/analyses'),
      request(app).post('/api/v1/intelligence/correlate').send({}),
      request(app).post('/api/v1/intelligence/explain').send({ agent_id: 'AGT-FIN-001' }),
    ];
    for (const req of checks) {
      const res = await req;
      expect(res.status).toBe(401);
    }
  });

  it('2. enforces strict RBAC: VIEWER denied (403), AUDITOR read-only (200 GET / 403 POST), ANALYST/ADMIN allowed', async () => {
    // VIEWER denied everything
    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/overview')
          .set('Authorization', 'Bearer tok-viewer')
      ).status
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/correlate')
          .set('Authorization', 'Bearer tok-viewer')
          .send({})
      ).status
    ).toBe(403);

    // AUDITOR can read but CANNOT mutate/analyze
    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/health')
          .set('Authorization', 'Bearer tok-auditor')
      ).status
    ).toBe(200);
    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/overview')
          .set('Authorization', 'Bearer tok-auditor')
      ).status
    ).toBe(200);
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/correlate')
          .set('Authorization', 'Bearer tok-auditor')
          .send({})
      ).status
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/explain')
          .set('Authorization', 'Bearer tok-auditor')
          .send({ agent_id: 'AGT-FIN-001' })
      ).status
    ).toBe(403);

    // SECURITY_ANALYST can both read and run analysis
    const analystRes = await request(app)
      .post('/api/v1/intelligence/correlate')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ window_minutes: 60 });
    expect(analystRes.status).toBe(201);
    expect(analystRes.body.decision_authority).toBe('DETERMINISTIC_ENGINE');
  });

  it('3. rejects invalid query params, strict-schema violations (422), and missing targets (404)', async () => {
    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/events?module=INVALID_MOD')
          .set('Authorization', 'Bearer tok-analyst')
      ).status
    ).toBe(422);

    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/agents/../../etc/assessment')
          .set('Authorization', 'Bearer tok-analyst')
      ).status
    ).toBe(404);

    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/agents/AGT-UNKNOWN-999/assessment')
          .set('Authorization', 'Bearer tok-analyst')
      ).status
    ).toBe(404);

    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/correlate')
          .set('Authorization', 'Bearer tok-analyst')
          .send({ unknown_field: true })
      ).status
    ).toBe(422);

    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/explain')
          .set('Authorization', 'Bearer tok-analyst')
          .send({})
      ).status
    ).toBe(422);
  });

  it('4. collects normalized events across all 5 modules (DELEGATE_ZERO, DATASHADOW, PHANTOMNET, PROOFLOOP, ORACLE_ZERO)', async () => {
    triggerCrossModuleTelemetry();

    const healthRes = await request(app)
      .get('/api/v1/intelligence/health')
      .set('Authorization', 'Bearer tok-analyst');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.connected_modules).toEqual([
      'DELEGATE_ZERO',
      'DATASHADOW',
      'PHANTOMNET',
      'PROOFLOOP',
      'ORACLE_ZERO',
    ]);
    for (const mod of healthRes.body.connected_modules) {
      expect(healthRes.body.module_event_counts[mod]).toBeGreaterThan(0);
    }

    const eventsRes = await request(app)
      .get('/api/v1/intelligence/events?limit=200')
      .set('Authorization', 'Bearer tok-analyst');
    expect(eventsRes.status).toBe(200);
    expect(eventsRes.body.decision_authority).toBe('DETERMINISTIC_ENGINE');
    expect(eventsRes.body.module_breakdown.DELEGATE_ZERO).toBeGreaterThan(0);
    expect(eventsRes.body.module_breakdown.DATASHADOW).toBeGreaterThan(0);
    expect(eventsRes.body.module_breakdown.PHANTOMNET).toBeGreaterThan(0);
    expect(eventsRes.body.module_breakdown.PROOFLOOP).toBeGreaterThan(0);
    expect(eventsRes.body.module_breakdown.ORACLE_ZERO).toBeGreaterThan(0);

    // Filter by request_id correlates the exact cross-module chain
    const reqEvents = await request(app)
      .get('/api/v1/intelligence/events?request_id=REQ-4A-EXFIL-01')
      .set('Authorization', 'Bearer tok-analyst');
    expect(reqEvents.status).toBe(200);
    const modsInReq = new Set(
      reqEvents.body.events.map((e: { source_module: string }) => e.source_module)
    );
    expect(modsInReq.has('DELEGATE_ZERO')).toBe(true);
    expect(modsInReq.has('DATASHADOW')).toBe(true);
    expect(modsInReq.has('PHANTOMNET')).toBe(true);
    expect(modsInReq.has('PROOFLOOP')).toBe(true);
    expect(modsInReq.has('ORACLE_ZERO')).toBe(true);
  });

  it('5. correlates events, computes contextual risk scores, and detects multi-module unusual activity patterns', async () => {
    triggerCrossModuleTelemetry();

    const overviewRes = await request(app)
      .get('/api/v1/intelligence/overview')
      .set('Authorization', 'Bearer tok-secadmin');
    expect(overviewRes.status).toBe(200);
    expect(overviewRes.body.decision_authority).toBe('DETERMINISTIC_ENGINE');
    expect(overviewRes.body.summary.correlated_clusters).toBeGreaterThan(0);
    expect(overviewRes.body.summary.cross_module_integrity_valid).toBe(true);

    const patternTypes = new Set(
      overviewRes.body.unusual_patterns.map(
        (p: { pattern_type: string }) => p.pattern_type
      )
    );
    expect(patternTypes.has('DECEPTION_TRAP_CONTACT')).toBe(true);
    expect(patternTypes.has('CREDENTIAL_OR_IDENTITY_COMPROMISE')).toBe(true);
    expect(patternTypes.has('DATA_EXFILTRATION_TRAJECTORY')).toBe(true);
    expect(patternTypes.has('REPEATED_UNAUTHORIZED_PROBING')).toBe(true);
    expect(patternTypes.has('MULTI_STAGE_CROSS_MODULE_CHAIN')).toBe(true);

    // Decoy-tripping agent AGT-SUP-001 must have CRITICAL contextual risk with evidence-based confidence
    const supAssessment = await request(app)
      .get('/api/v1/intelligence/agents/AGT-SUP-001/assessment')
      .set('Authorization', 'Bearer tok-secadmin');
    expect(supAssessment.status).toBe(200);
    expect(supAssessment.body.contextual_risk.level).toBe('CRITICAL');
    expect(supAssessment.body.contextual_risk.score).toBeGreaterThanOrEqual(75);
    expect(supAssessment.body.contextual_risk.confidence).toBeGreaterThan(0.5);
    expect(supAssessment.body.suspicion_explanation.is_suspicious).toBe(true);
    expect(supAssessment.body.suspicion_explanation.source_origin).toBe(
      'DETERMINISTIC_RULE_ENGINE'
    );
    expect(
      supAssessment.body.recommended_responses.some(
        (r: { action_code: string; auto_execution_permitted: boolean }) =>
          r.action_code === 'CONTAIN_AGENT' && r.auto_execution_permitted === false
      )
    ).toBe(true);

    // Benign agent AGT-HR-001 (no suspicious events) remains LOW risk and non-suspicious
    const hrAssessment = await request(app)
      .get('/api/v1/intelligence/agents/AGT-HR-001/assessment')
      .set('Authorization', 'Bearer tok-secadmin');
    expect(hrAssessment.status).toBe(200);
    expect(hrAssessment.body.contextual_risk.level).toBe('LOW');
    expect(hrAssessment.body.suspicion_explanation.is_suspicious).toBe(false);
  });

  it('6. clearly separates deterministic decisions from AI advisory and never masks missing API key or upstream errors', async () => {
    triggerCrossModuleTelemetry();

    // A. Default explain (use_ai=false): deterministic only, AI NOT_REQUESTED
    const detOnly = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ request_id: 'REQ-4A-DECOY-01', use_ai: false });
    expect(detOnly.status).toBe(200);
    expect(detOnly.body.deterministic_explanation.decision_authority).toBe(
      'DETERMINISTIC_ENGINE'
    );
    expect(detOnly.body.ai_advisory.status).toBe('NOT_REQUESTED');
    expect(detOnly.body.ai_advisory.decision_authority).toBe(
      'AI_ADVISORY_NON_BINDING'
    );
    expect(detOnly.body.ai_advisory.can_override_deterministic_decision).toBe(false);
    expect(detOnly.body.ai_advisory.advisory).toBeNull();

    // B. use_ai=true without GEMINI_API_KEY: honest UNAVAILABLE_NO_API_KEY, never fabricated text
    const noKeyRes = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ request_id: 'REQ-4A-DECOY-01', use_ai: true });
    expect(noKeyRes.status).toBe(200);
    expect(noKeyRes.body.ai_advisory.status).toBe('UNAVAILABLE_NO_API_KEY');
    expect(noKeyRes.body.ai_advisory.advisory).toBeNull();
    expect(noKeyRes.body.ai_advisory.error_detail).toContain('GEMINI_API_KEY');

    // strict_ai=true returns HTTP 503 when key missing
    const noKeyStrict = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ request_id: 'REQ-4A-DECOY-01', use_ai: true, strict_ai: true });
    expect(noKeyStrict.status).toBe(503);
    expect(noKeyStrict.body.ai_advisory.status).toBe('UNAVAILABLE_NO_API_KEY');

    // C. Live structured AI advisory (via test hook) stays strictly non-binding and never alters deterministic verdict
    setIntelligenceAiGeneratorForTests(async () => ({
      model: 'gemini-4-hydrogen',
      advisory: {
        executive_summary:
          'Agent AGT-SUP-001 interacted with synthetic decoy FINANCE_DECOY_LEDGER.',
        suspicion_narrative:
          'Accessing a synthetic canary ledger has zero legitimate workflow justification and corroborates lateral probing.',
        attack_hypothesis: 'Unauthorized financial discovery / decoy contact.',
        prioritized_recommendations: [
          {
            action: 'Review and contain AGT-SUP-001 via PHANTOMNET',
            rationale: 'Prevent further canary or confidential probing.',
            target_module: 'PHANTOMNET',
            urgency: 'IMMEDIATE',
          },
        ],
        limitations_and_caveats: [
          'Includes synthetic demonstration telemetry; advisory does not auto-execute containment.',
        ],
      },
    }));

    const withAiRes = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ request_id: 'REQ-4A-DECOY-01', use_ai: true });
    expect(withAiRes.status).toBe(200);
    expect(withAiRes.body.ai_advisory.status).toBe('GENERATED');
    expect(withAiRes.body.ai_advisory.model).toBe('gemini-4-hydrogen');
    expect(withAiRes.body.ai_advisory.can_override_deterministic_decision).toBe(false);
    expect(withAiRes.body.ai_advisory.advisory.executive_summary).toContain(
      'FINANCE_DECOY_LEDGER'
    );
    // Deterministic agent status was NOT modified by AI advisory
    const supAgent = store.agents.find((a) => a.id === 'AGT-SUP-001');
    expect(supAgent?.status).toBe('ACTIVE');

    // D. Upstream Gemini error propagates truthfully (502 when strict_ai=true)
    setIntelligenceAiGeneratorForTests(async () => {
      throw new Error('RESOURCE_EXHAUSTED: Upstream quota reached');
    });
    const errRes = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ request_id: 'REQ-4A-DECOY-01', use_ai: true, strict_ai: true });
    expect(errRes.status).toBe(502);
    expect(errRes.body.ai_advisory.status).toBe('UPSTREAM_ERROR');
    expect(errRes.body.ai_advisory.advisory).toBeNull();
    expect(errRes.body.ai_advisory.error_detail).toContain('RESOURCE_EXHAUSTED');
  });

  it('7. preserves tamper-evident AuditService & ORACLE ZERO evidence with 100% UnifiedIntegrityService pass', async () => {
    triggerCrossModuleTelemetry();

    const corrRes = await request(app)
      .post('/api/v1/intelligence/correlate')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        agent_id: 'AGT-RES-001',
        window_minutes: 60,
        include_synthetic: true,
        record_evidence: true,
      });

    expect(corrRes.status).toBe(201);
    const analysis = corrRes.body;
    expect(analysis.analysis_id).toMatch(/^INT-[A-F0-9]{8}$/);
    expect(analysis.evidence_traceability.analysis_digest).toMatch(/^[a-f0-9]{64}$/);
    expect(analysis.evidence_traceability.audit_record_id).toBeTruthy();
    expect(analysis.evidence_traceability.audit_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(analysis.evidence_traceability.oracle_evidence_id).toBeTruthy();
    expect(analysis.evidence_traceability.oracle_ledger_entry_id).toBeTruthy();

    // Retrievable via GET /analyses/:analysisId
    const fetchRes = await request(app)
      .get(`/api/v1/intelligence/analyses/${analysis.analysis_id}`)
      .set('Authorization', 'Bearer tok-auditor');
    expect(fetchRes.status).toBe(200);
    expect(fetchRes.body.analysis_id).toBe(analysis.analysis_id);

    // Explainable by analysis_id
    const expRes = await request(app)
      .post('/api/v1/intelligence/explain')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ analysis_id: analysis.analysis_id });
    expect(expRes.status).toBe(200);
    expect(expRes.body.target_type).toBe('ANALYSIS');
    expect(expRes.body.deterministic_explanation.is_suspicious).toBe(true);

    // Verify all cryptographic chains & cross-module provenance remain 100% INTACT
    expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    const oracleIntegrity = OracleZeroService.integrity.verifyFullLedger(store, {
      recordIncidents: false,
    });
    expect(oracleIntegrity.valid).toBe(true);
    expect(oracleIntegrity.status).toBe('INTACT');

    const unifiedIntegrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    expect(unifiedIntegrity.valid).toBe(true);
    expect(unifiedIntegrity.overall_status).toBe('INTACT');
    expect(unifiedIntegrity.total_issues).toBe(0);

    // Also confirm via live HTTP /api/v1/system/integrity
    const sysIntRes = await request(app)
      .get('/api/v1/system/integrity')
      .set('Authorization', 'Bearer tok-super');
    expect(sysIntRes.status).toBe(200);
    expect(sysIntRes.body.valid).toBe(true);
    expect(sysIntRes.body.overall_status).toBe('INTACT');
  });
});
