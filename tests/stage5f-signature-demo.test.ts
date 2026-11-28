import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { DemoReportGenerator } from '../server/services/demo/demoReportGenerator.ts';
import { DemoScenarioRegistry } from '../server/services/demo/demoScenarioRegistry.ts';
import { SignatureDemoOrchestrator } from '../server/services/demo/signatureDemoOrchestrator.ts';
import { EndToEndTrustOrchestrator } from '../server/services/e2e/endToEndTrustOrchestrator.ts';
import { OracleIntegrityService } from '../server/services/oracle/oracleIntegrityService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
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
    uid: 'uid-super-5f',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin-1': {
    uid: 'uid-secadmin-5f-1',
    email: 'secadmin1@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin One',
  },
  'tok-secadmin-2': {
    uid: 'uid-secadmin-5f-2',
    email: 'secadmin2@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin Two',
  },
  'tok-auditor': {
    uid: 'uid-auditor-5f',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
};

const SEEDED_REAL_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
];

describe('Stage 5F — Ultimate Hackathon Demonstration, Final Integration & Presentation Readiness', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    setFirebaseTokenVerifierForTests(async (token: string) => {
      const found = TOKENS[token];
      if (!found) throw new Error(`Invalid test token '${token}'`);
      return {
        uid: found.uid,
        email: found.email,
        email_verified: found.email_verified,
        role: found.role,
        name: found.name,
      };
    });

    const created = createSecurityApiApp({ seed: true });
    store = created.store;
    app = created.app;
  });

  afterEach(() => {
    clearOperatorRoleOverridesForTests();
  });

  // =========================================================================
  // PART 1: SCENARIO A — THE COMPROMISED AGENT
  // =========================================================================
  it('1. executes Scenario A (The Compromised Agent) and verifies DELEGATE ZERO identity containment without mutating real agents', async () => {
    const actor = { actorLabel: 'Security Admin', actorKey: 'actor:secadmin' };
    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
        include_ai_advisory: false,
      },
      actor,
      'SECURITY_ADMIN'
    );

    expect(run.status).toBe('COMPLETED');
    expect(run.scenario_id).toBe('DEMO-A-IDENTITY-COMPROMISE');
    expect(run.is_synthetic_demo).toBe(true);
    expect(run.provenance_label).toBe('SYNTHETIC_SIGNATURE_DEMO');

    // Expected verdict is ATTACK_CONTAINED_AND_VERIFIED or ATTACK_BLOCKED_AND_VERIFIED
    expect(['ATTACK_CONTAINED_AND_VERIFIED', 'ATTACK_BLOCKED_AND_VERIFIED']).toContain(
      run.verdict.outcome
    );

    // Verify PROOFLOOP records exist
    expect(run.proofloop_verification_ids.length).toBeGreaterThan(0);
    const proofRecord = store.proofLoopRecords.find(
      (r) => r.verification_id === run.proofloop_verification_ids[0]
    );
    expect(proofRecord).toBeDefined();
    expect(proofRecord?.verification_status).toBe('VERIFIED');

    // Verify real agents were never mutated
    for (const realId of SEEDED_REAL_AGENT_IDS) {
      const realAgent = store.agents.find((a) => a.id === realId);
      expect(realAgent?.status).toBe('ACTIVE');
    }
  });

  // =========================================================================
  // PART 2: SCENARIO B — DATA EXFILTRATION ATTACK
  // =========================================================================
  it('2. executes Scenario B (Data Exfiltration) and verifies DATASHADOW egress blocking and containment', async () => {
    const actor = { actorLabel: 'Security Admin', actorKey: 'actor:secadmin' };
    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
        include_ai_advisory: false,
      },
      actor,
      'SECURITY_ADMIN'
    );

    expect(run.status).toBe('COMPLETED');
    expect(run.scenario_id).toBe('DEMO-B-CONFIDENTIAL-EXFILTRATION');
    expect(run.target_destination).toBeDefined();

    // Confirm DATASHADOW step blocked the egress attempt
    const dataSecStep = run.timeline.find((t) => t.stage === 'DATA_SECURITY');
    expect(dataSecStep).toBeDefined();
    expect(dataSecStep?.execution_status).toBe('BLOCKED');

    // Verify containment was applied
    expect(run.response_summary?.synthetic_containment_applied).toBe(true);
    expect(run.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');
  });

  // =========================================================================
  // PART 3: SCENARIO C — COORDINATED MULTI-AGENT ATTACK (PRIMARY SIGNATURE DEMO)
  // =========================================================================
  it('3. executes Scenario C (Coordinated Multi-Agent Attack) involving >=3 synthetic agents, delegation escalation, and decoy canary breach', async () => {
    const actor = { actorLabel: 'Super Admin', actorKey: 'actor:superadmin' };
    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-C-COORDINATED-MULTI-AGENT',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
        include_ai_advisory: true,
      },
      actor,
      'SUPER_ADMIN'
    );

    expect(run.status).toBe('COMPLETED');
    expect(run.scenario_id).toBe('DEMO-C-COORDINATED-MULTI-AGENT');

    // Involves at least 3 synthetic entities in the demo universe
    expect(run.synthetic_universe_agents.length).toBeGreaterThanOrEqual(3);
    expect(run.synthetic_attacker_agent_ids.length).toBeGreaterThanOrEqual(2);

    // Threat detection step confirms canary breached
    const threatStep = run.timeline.find((t) => t.stage === 'THREAT_DETECTION');
    expect(threatStep).toBeDefined();
    expect(threatStep?.description).toContain('FINANCE_DECOY_LEDGER canary breached');

    // Unified correlation confirms multi-agent context
    expect(run.intelligence_summary).not.toBeNull();
    expect(run.intelligence_summary?.contextual_risk_score).toBeGreaterThanOrEqual(70);

    // Oracle Zero Ledger contains indexed records
    expect(run.oracle_ledger_entry_ids.length).toBeGreaterThan(0);
    const ledgerValid = OracleIntegrityService.verifyFullLedger(store).valid;
    expect(ledgerValid).toBe(true);

    // Final verdict is confirmed contained and verified
    expect(run.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');
  });

  // =========================================================================
  // PART 4: LIFECYCLE CONTROLS (STEP-BY-STEP, PAUSE, RESUME, STOP, RESET)
  // =========================================================================
  it('4. supports granular lifecycle controls: step-by-step advance, pause, resume, stop, and safe reset', async () => {
    const actor = { actorLabel: 'Operator', actorKey: 'actor:operator' };

    // Start step-by-step
    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
        step_by_step: true,
      },
      actor,
      'SECURITY_ADMIN'
    );

    expect(run.status).toBe('RUNNING');
    expect(run.current_stage_index).toBe(0);

    // Advance to next stage
    await SignatureDemoOrchestrator.advanceRun(store, run.run_id, actor);
    expect(run.current_stage_index).toBe(1);

    // Pause run
    SignatureDemoOrchestrator.pauseRun(store, run.run_id, actor);
    expect(run.status).toBe('PAUSED');

    // Advancing while paused must be rejected
    await expect(
      SignatureDemoOrchestrator.advanceRun(store, run.run_id, actor)
    ).rejects.toThrow(/PAUSED/);

    // Resume run
    SignatureDemoOrchestrator.resumeRun(store, run.run_id, actor, 2);
    expect(run.status).toBe('RUNNING');
    expect(run.playback_speed).toBe(2);

    // Stop run safely
    SignatureDemoOrchestrator.stopRun(store, run.run_id, actor);
    expect(run.status).toBe('STOPPED');
    expect(run.stopped_at).toBeDefined();

    // Reset synthetic environment safely
    const resetRes = SignatureDemoOrchestrator.resetSyntheticEnvironment(
      store,
      actor,
      'Stage 5F test reset'
    );
    expect(resetRes.reset).toBe(true);
    expect(resetRes.synthetic_agents_cleaned.length).toBeGreaterThan(0);
    expect(resetRes.permanent_evidence_preserved).toBe(true);
  });

  // =========================================================================
  // PART 5: DUAL-CONTROL HUMAN APPROVAL IN APPROVAL_REQUIRED MODE
  // =========================================================================
  it('5. enforces dual-control approval in APPROVAL_REQUIRED mode and verifies state transition', async () => {
    const actor = { actorLabel: 'Initiating Operator', actorKey: 'actor:init' };
    const approverActor = {
      actorLabel: 'Secondary Approver',
      actorKey: 'actor:approver',
    };

    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
        response_mode: 'APPROVAL_REQUIRED',
        auto_approve_synthetic: false,
      },
      actor,
      'SECURITY_ADMIN'
    );

    // At response decision, plan requires approval
    expect(run.response_summary?.plan_status).toBe('PENDING_APPROVAL');
    expect(run.response_summary?.actions_executed.length).toBe(0);

    // Now submit authorized approval
    await SignatureDemoOrchestrator.approveRunResponse(
      store,
      run.run_id,
      approverActor,
      'Stage 5F test dual-control approval'
    );

    expect(run.response_summary?.plan_status).toBe('EXECUTED');
    expect(run.response_summary?.verification_passed).toBe(true);
    expect(run.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');
  });

  // =========================================================================
  // PART 6: EVIDENCE REPORT GENERATION (JSON & HTML)
  // =========================================================================
  it('6. generates standalone tamper-evident JSON and HTML reports with synthetic demo provenance', async () => {
    const actor = { actorLabel: 'Security Admin', actorKey: 'actor:secadmin' };
    const run = await SignatureDemoOrchestrator.startDemo(
      store,
      {
        scenario_id: 'DEMO-C-COORDINATED-MULTI-AGENT',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
      },
      actor,
      'SECURITY_ADMIN'
    );

    // JSON Report
    const jsonReport = DemoReportGenerator.buildJsonReport(store, run);
    expect(jsonReport.executive_summary.run_id).toBe(run.run_id);
    expect(Array.isArray(jsonReport.timeline)).toBe(true);
    expect((jsonReport.timeline as unknown[]).length).toBe(run.timeline.length);
    expect(jsonReport.executive_summary.verdict_outcome).toBe(run.verdict.outcome);

    // HTML Report
    const htmlReport = DemoReportGenerator.renderHtmlReport(store, run);
    expect(typeof htmlReport).toBe('string');
    expect(htmlReport).toContain('TRUSTFABRIC NEXUS');
    expect(htmlReport).toContain('SYNTHETIC_SIGNATURE_DEMO');
    expect(htmlReport).toContain('SIM-AGT-DEMO-*');
    expect(htmlReport).toContain(run.run_id);
    expect(htmlReport).toContain(run.verdict.outcome || 'ATTACK_CONTAINED_AND_VERIFIED');
    expect(htmlReport).toContain('ORACLE ZERO');
  });

  // =========================================================================
  // PART 7: REST API ENDPOINT INTEGRATION (/api/v1/demo/*)
  // =========================================================================
  it('7. exposes full lifecycle controls over REST API with RBAC security', async () => {
    // Health check
    const healthRes = await request(app)
      .get('/api/v1/demo/health')
      .set('Authorization', 'Bearer tok-auditor');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.status).toBe('READY');

    // Scenarios list
    const scRes = await request(app)
      .get('/api/v1/demo/scenarios')
      .set('Authorization', 'Bearer tok-auditor');
    expect(scRes.status).toBe(200);
    expect(scRes.body.scenarios.length).toBe(3);

    // Start demo via POST /api/v1/demo/start
    const startRes = await request(app)
      .post('/api/v1/demo/start')
      .set('Authorization', 'Bearer tok-secadmin-1')
      .send({
        scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        auto_approve_synthetic: true,
      });

    expect([200, 201]).toContain(startRes.status);
    const runId = startRes.body.run_id;
    expect(runId).toBeDefined();

    // Fetch report over API
    const reportRes = await request(app)
      .get(`/api/v1/demo/runs/${runId}/report`)
      .set('Authorization', 'Bearer tok-secadmin-1');
    expect(reportRes.status).toBe(200);
    expect(reportRes.body.executive_summary.run_id).toBe(runId);

    // Fetch HTML report over API
    const htmlRes = await request(app)
      .get(`/api/v1/demo/runs/${runId}/report?format=html`)
      .set('Authorization', 'Bearer tok-secadmin-1');
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.header['content-type']).toContain('text/html');
  });
});
