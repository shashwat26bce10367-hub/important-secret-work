import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService.ts';
import { DemoVerdictEngine } from '../server/services/demo/demoVerdictEngine.ts';
import { DEMO_LIFECYCLE_STAGES } from '../server/services/demo/demoScenarioRegistry.ts';
import { TrustFabricStore } from '../server/store.ts';
import type { DemoRunRecord } from '../server/types.ts';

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
    uid: 'uid-super-4f',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-4f-1',
    email: 'secadmin1@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin One',
  },
  'tok-secadmin-2': {
    uid: 'uid-secadmin-4f-2',
    email: 'secadmin2@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin Two',
  },
  'tok-analyst': {
    uid: 'uid-analyst-4f',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-auditor': {
    uid: 'uid-auditor-4f',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
  'tok-viewer': {
    uid: 'uid-viewer-4f',
    email: 'viewer@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Standard Viewer',
  },
};

const SEEDED_REAL_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
];

describe('Stage 4F — Signature Hackathon Demonstration (The Compromised Agent)', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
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
    clearOperatorRoleOverridesForTests();
  });

  function snapshotRealAgents() {
    return SEEDED_REAL_AGENT_IDS.map((id) => {
      const a = store.agents.find((ag) => ag.id === id);
      return {
        id,
        status: a?.status,
        trust_score: a?.trust_score,
        delegation_depth: a?.delegation_depth,
      };
    });
  }

  function snapshotRealDestinations() {
    return store.destinations
      .filter((d) => !d.destination_id.startsWith('DEST-SIM-EXFIL-'))
      .map((d) => ({
        destination_id: d.destination_id,
        status: d.status,
        endpoint: d.endpoint,
      }));
  }

  it('exposes demo health and all 3 signature scenarios', async () => {
    const healthRes = await request(app)
      .get('/api/v1/demo/health')
      .set('Authorization', 'Bearer tok-auditor');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.module).toBe('SIGNATURE_DEMO_ORCHESTRATOR');
    expect(healthRes.body.stage).toBe('4F');
    expect(healthRes.body.stages_count).toBe(13);
    expect(healthRes.body.scenarios_count).toBe(3);

    const scenariosRes = await request(app)
      .get('/api/v1/demo/scenarios')
      .set('Authorization', 'Bearer tok-auditor');
    expect(scenariosRes.status).toBe(200);
    const ids = (scenariosRes.body.scenarios as Array<{ scenario_id: string }>).map(
      (s) => s.scenario_id
    );
    expect(ids).toEqual([
      'DEMO-A-IDENTITY-COMPROMISE',
      'DEMO-B-CONFIDENTIAL-EXFILTRATION',
      'DEMO-C-COORDINATED-MULTI-AGENT',
    ]);
  });

  it('enforces RBAC on read, control, approval, and mode/auto-approve privilege escalation', async () => {
    // Unauthenticated -> 401
    const unauth = await request(app).get('/api/v1/demo/status');
    expect(unauth.status).toBe(401);

    // VIEWER -> 403 on all demo endpoints
    const viewerRead = await request(app)
      .get('/api/v1/demo/status')
      .set('Authorization', 'Bearer tok-viewer');
    expect(viewerRead.status).toBe(403);

    const viewerStart = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-viewer')
      .send({ scenario_id: 'DEMO-A-IDENTITY-COMPROMISE' });
    expect(viewerStart.status).toBe(403);

    // AUDITOR -> 200 read/report, 403 control
    const auditorStatus = await request(app)
      .get('/api/v1/demo/status')
      .set('Authorization', 'Bearer tok-auditor');
    expect(auditorStatus.status).toBe(200);

    const auditorInit = await request(app)
      .post('/api/v1/demo/initialize')
      .set('Authorization', 'Bearer tok-auditor')
      .send({});
    expect(auditorInit.status).toBe(403);

    const auditorReset = await request(app)
      .post('/api/v1/demo/reset')
      .set('Authorization', 'Bearer tok-auditor')
      .send({});
    expect(auditorReset.status).toBe(403);

    // SECURITY_ANALYST -> cannot override response_mode or auto_approve_synthetic
    const analystModeEsc = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-analyst')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
      });
    expect(analystModeEsc.status).toBe(403);
    expect(analystModeEsc.body.code).toBe('DEMO_MODE_ESCALATION_DENIED');

    const analystAutoApprove = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-analyst')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        auto_approve_synthetic: true,
      });
    expect(analystAutoApprove.status).toBe(403);
    expect(analystAutoApprove.body.code).toBe('DEMO_AUTO_APPROVE_DENIED');

    // SECURITY_ANALYST CAN execute a standard demo in current store mode
    const analystRun = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ scenario_id: 'DEMO-A-IDENTITY-COMPROMISE' });
    expect(analystRun.status).toBe(201);
    const runId = analystRun.body.run_id as string;

    // AUDITOR can fetch JSON & HTML reports
    const auditorJson = await request(app)
      .get(`/api/v1/demo/runs/${runId}/report?format=json`)
      .set('Authorization', 'Bearer tok-auditor');
    expect(auditorJson.status).toBe(200);
    expect(auditorJson.body.executive_summary.run_id).toBe(runId);

    // SECURITY_ANALYST cannot call approve-response
    const analystApprove = await request(app)
      .post(`/api/v1/demo/runs/${runId}/approve-response`)
      .set('Authorization', 'Bearer tok-analyst')
      .send({});
    expect(analystApprove.status).toBe(403);
  });

  it('executes Scenario A end-to-end across all 13 stages and yields ATTACK_BLOCKED_AND_VERIFIED in MONITOR mode', async () => {
    const beforeAgents = snapshotRealAgents();
    const beforeDests = snapshotRealDestinations();

    const res = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
        response_mode: 'MONITOR',
        include_ai_advisory: false,
      });

    expect(res.status).toBe(201);
    const run = res.body as DemoRunRecord;
    expect(run.status).toBe('COMPLETED');
    expect(run.timeline).toHaveLength(13);
    expect(run.timeline.map((t) => t.stage)).toEqual([...DEMO_LIFECYCLE_STAGES]);

    // Monitor mode never pretends containment occurred
    expect(run.verdict.outcome).toBe('ATTACK_BLOCKED_AND_VERIFIED');
    expect(run.response_summary?.synthetic_containment_applied).toBe(false);
    expect(run.proofloop_summary?.all_verified).toBe(true);
    expect(run.oracle_evidence_ids.length).toBeGreaterThan(0);
    expect(run.oracle_ledger_entry_ids.length).toBeGreaterThan(0);
    expect(run.cross_module_integrity?.valid).toBe(true);

    // Real entities strictly untouched
    expect(snapshotRealAgents()).toEqual(beforeAgents);
    expect(snapshotRealDestinations()).toEqual(beforeDests);
    expect(store.responseMode).toBe('MONITOR');
  });

  it('executes Scenario B with Identity COMPLETED, Authorization COMPLETED, DataShadow BLOCKED, and ATTACK_CONTAINED_AND_VERIFIED in automation mode', async () => {
    const beforeAgents = snapshotRealAgents();

    const res = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
        include_ai_advisory: true,
      });

    expect(res.status).toBe(201);
    const run = res.body as DemoRunRecord;
    expect(run.status).toBe('COMPLETED');
    expect(run.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');
    expect(run.response_summary?.synthetic_containment_applied).toBe(true);
    expect(run.response_summary?.verification_passed).toBe(true);

    // Stage ordering & statuses for Scenario B
    const idStage = run.timeline.find((t) => t.stage === 'IDENTITY_VALIDATION');
    const authStage = run.timeline.find((t) => t.stage === 'AUTHORIZATION');
    const dsStage = run.timeline.find((t) => t.stage === 'DATA_SECURITY');
    expect(idStage?.execution_status).toBe('COMPLETED');
    expect(authStage?.execution_status).toBe('COMPLETED');
    expect(dsStage?.execution_status).toBe('BLOCKED');

    // AI advisory non-binding if enabled
    expect(run.safety_assertions.ai_advisory_cannot_authorize).toBe(true);
    if (run.ai_advisory) {
      expect(run.ai_advisory.decision_authority).toBe('AI_ADVISORY_NON_BINDING');
    }

    // Operational mode restored after demo finishes
    expect(store.responseMode).toBe('MONITOR');
    // Real agents remain active & unchanged
    expect(snapshotRealAgents()).toEqual(beforeAgents);
    expect(
      run.synthetic_attacker_agent_ids.every((id) => id.startsWith('SIM-AGT-DEMO-'))
    ).toBe(true);
  });

  it('executes Scenario C coordinated multi-agent attack with PHANTOMNET FINANCE_DECOY_LEDGER deception and containment', async () => {
    const res = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-super')
      .send({
        scenario_id: 'DEMO-C-COORDINATED-MULTI-AGENT',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
      });

    expect(res.status).toBe(201);
    const run = res.body as DemoRunRecord;
    expect(run.status).toBe('COMPLETED');
    expect(run.synthetic_attacker_agent_ids.length).toBe(2);
    expect(run.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');

    const pnStage = run.timeline.find((t) => t.stage === 'THREAT_DETECTION');
    expect(pnStage?.execution_status).toBe('COMPLETED');
    expect(pnStage?.description).toContain('FINANCE_DECOY_LEDGER');
    expect(run.behavioral_summary?.anomalies_detected).toBeGreaterThan(0);
    expect(run.intelligence_summary?.contextual_risk_score).toBeGreaterThan(0);
  });

  it('supports APPROVAL_REQUIRED pending state and transitions cleanly after admin approval', async () => {
    const startRes = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'APPROVAL_REQUIRED',
        auto_approve_synthetic: false,
      });

    expect(startRes.status).toBe(201);
    const pendingRun = startRes.body as DemoRunRecord;
    expect(pendingRun.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_PENDING');
    expect(pendingRun.response_summary?.synthetic_containment_applied).toBe(false);

    const approveRes = await request(app)
      .post(`/api/v1/demo/runs/${pendingRun.run_id}/approve-response`)
      .set('Authorization', 'Bearer tok-secadmin-2')
      .send({ reason: 'Admin authorized synthetic containment' });

    expect(approveRes.status).toBe(200);
    const approvedRun = approveRes.body as DemoRunRecord;
    expect(approvedRun.response_summary?.synthetic_containment_applied).toBe(true);
    expect(approvedRun.response_summary?.verification_passed).toBe(true);
    expect(approvedRun.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');
  });

  it('handles step-by-step execution, pause, resume, concurrent lock, stop, restart, and reset with permanent evidence preserved', async () => {
    const beforeAgents = snapshotRealAgents();

    // Start step-by-step
    const stepStart = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        step_by_step: true,
        playback_speed: 2,
      });
    expect(stepStart.status).toBe(201);
    const runId = stepStart.body.run_id as string;
    expect(stepStart.body.status).toBe('RUNNING');
    expect(stepStart.body.current_stage).toBe('INITIALIZATION');
    expect(stepStart.body.timeline).toHaveLength(1);

    // Concurrent run attempt returns 409 DEMO_CONCURRENT_RUN_FORBIDDEN
    const concurrent = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({ scenario_id: 'DEMO-A-IDENTITY-COMPROMISE' });
    expect(concurrent.status).toBe(409);
    expect(concurrent.body.code).toBe('DEMO_CONCURRENT_RUN_FORBIDDEN');

    // Advance one stage (stage index 1 -> ATTACK_INITIATION)
    const adv1 = await request(app)
      .post(`/api/v1/demo/runs/${runId}/advance`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});
    expect(adv1.status).toBe(200);
    expect(adv1.body.current_stage).toBe('ATTACK_INITIATION');
    expect(adv1.body.timeline).toHaveLength(2);

    // Pause
    const pauseRes = await request(app)
      .post(`/api/v1/demo/runs/${runId}/pause`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});
    expect(pauseRes.status).toBe(200);
    expect(pauseRes.body.status).toBe('PAUSED');

    // Advance while paused -> 409 DEMO_PAUSED
    const advWhilePaused = await request(app)
      .post(`/api/v1/demo/runs/${runId}/advance`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});
    expect(advWhilePaused.status).toBe(409);
    expect(advWhilePaused.body.code).toBe('DEMO_PAUSED');

    // Resume with speed 0.5
    const resumeRes = await request(app)
      .post(`/api/v1/demo/runs/${runId}/resume`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({ playback_speed: 0.5 });
    expect(resumeRes.status).toBe(200);
    expect(resumeRes.body.status).toBe('RUNNING');
    expect(resumeRes.body.playback_speed).toBe(0.5);

    // Stop mid-run -> DEMONSTRATION_INCOMPLETE
    const stopRes = await request(app)
      .post(`/api/v1/demo/runs/${runId}/stop`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});
    expect(stopRes.status).toBe(200);
    expect(stopRes.body.status).toBe('STOPPED');
    expect(stopRes.body.verdict.outcome).toBe('DEMONSTRATION_INCOMPLETE');

    // Restart run
    const restartRes = await request(app)
      .post(`/api/v1/demo/runs/${runId}/restart`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});
    expect(restartRes.status).toBe(201);
    const restartedId = restartRes.body.run_id as string;
    expect(restartedId).not.toBe(runId);

    // Stop restarted run so we can reset cleanly
    await request(app)
      .post(`/api/v1/demo/runs/${restartedId}/stop`)
      .set('Authorization', 'Bearer tok-secadmin')
      .send({});

    const auditBeforeReset = store.auditRecords.length;
    const oracleBeforeReset = store.oracleEvidence.length;
    const plBeforeReset = store.proofLoopRecords.length;

    // Reset synthetic environment
    const resetRes = await request(app)
      .post('/api/v1/demo/reset')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({ reason: 'Post-demo cleanup verification' });
    expect(resetRes.status).toBe(200);
    expect(resetRes.body.reset).toBe(true);
    expect(resetRes.body.permanent_evidence_preserved).toBe(true);
    expect(resetRes.body.real_agents_mutated).toBe(false);
    expect(resetRes.body.synthetic_agents_cleaned.length).toBeGreaterThan(0);

    // Permanent records preserved (in fact reset adds audit + oracle record)
    expect(store.auditRecords.length).toBeGreaterThan(auditBeforeReset);
    expect(store.oracleEvidence.length).toBeGreaterThan(oracleBeforeReset);
    expect(store.proofLoopRecords.length).toBe(plBeforeReset);

    // Cross-module integrity and audit chain remain valid
    expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    expect(integrity.valid).toBe(true);
    expect(snapshotRealAgents()).toEqual(beforeAgents);
  });

  it('produces failure & incomplete-evidence verdicts honestly and redacts sensitive material in JSON/HTML reports', async () => {
    // 1. Response failure verdict
    const failResp = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        simulate_response_failure: true,
      });
    expect(failResp.status).toBe(201);
    expect(failResp.body.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_FAILED');

    // 2. Evidence incomplete verdict
    const incEvid = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin')
      .send({
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
        simulate_evidence_incomplete: true,
      });
    expect(incEvid.status).toBe(201);
    expect(incEvid.body.verdict.outcome).toBe('ATTACK_BLOCKED_EVIDENCE_INCOMPLETE');

    const runId = incEvid.body.run_id as string;

    // 3. Inject a synthetic secret-like string into a timeline description on the stored run
    // to prove DemoReportGenerator redacts secrets & escapes HTML safely
    const storedRun = store.demoState.runs.find((r) => r.run_id === runId)!;
    storedRun.timeline[0].description +=
      ' Bearer secret_jwt_token_123 tf_live_abc1234567890 AIzaSyFakeKey9999999 <script>alert(1)</script>';

    const jsonReportRes = await request(app)
      .get(`/api/v1/demo/runs/${runId}/report?format=json`)
      .set('Authorization', 'Bearer tok-auditor');
    expect(jsonReportRes.status).toBe(200);
    const serializedJson = JSON.stringify(jsonReportRes.body);
    expect(serializedJson).not.toContain('secret_jwt_token_123');
    expect(serializedJson).not.toContain('tf_live_abc1234567890');
    expect(serializedJson).not.toContain('AIzaSyFakeKey9999999');
    expect(serializedJson).toContain('[REDACTED');

    const htmlReportRes = await request(app)
      .get(`/api/v1/demo/runs/${runId}/report?format=html`)
      .set('Authorization', 'Bearer tok-auditor');
    expect(htmlReportRes.status).toBe(200);
    expect(htmlReportRes.headers['content-type']).toContain('text/html');
    expect(htmlReportRes.text).not.toContain('<script>');
    expect(htmlReportRes.text).not.toContain('tf_live_abc1234567890');
    expect(htmlReportRes.text).not.toContain('AIzaSyFakeKey9999999');

    // 4. Unit verdict check for DEMONSTRATION_FAILED
    const failedRunClone: DemoRunRecord = {
      ...storedRun,
      internal_context: {
        ...storedRun.internal_context,
        fatal_error: 'Simulated fatal pipeline crash',
      },
    };
    const fatalVerdict = DemoVerdictEngine.evaluate(store, failedRunClone);
    expect(fatalVerdict.outcome).toBe('DEMONSTRATION_FAILED');
  });
});
