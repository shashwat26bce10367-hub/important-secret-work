import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService.ts';
import { TrustFabricStore } from '../server/store.ts';
import type { AttackScenarioId } from '../server/types.ts';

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
    uid: 'uid-super-4e',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-4e-1',
    email: 'secadmin1@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin One',
  },
  'tok-secadmin-2': {
    uid: 'uid-secadmin-4e-2',
    email: 'secadmin2@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin Two',
  },
  'tok-analyst': {
    uid: 'uid-analyst-4e',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-auditor': {
    uid: 'uid-auditor-4e',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
  'tok-viewer': {
    uid: 'uid-viewer-4e',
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

describe('Stage 4E — Cross-Module Automated Response & Security Orchestration Engine', () => {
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

  async function runSimulation(scenarioId: AttackScenarioId) {
    const res = await request(app)
      .post('/api/v1/simulation/execute')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ scenario_id: scenarioId });
    expect(res.status).toBe(201);
    return res.body as {
      run_id: string;
      attacker: { agent_id: string };
      evidence_refs: { incident_ids: string[]; request_ids: string[] };
    };
  }

  function snapshotRealAgents() {
    return SEEDED_REAL_AGENT_IDS.map((id) => {
      const a = store.agents.find((ag) => ag.id === id);
      return {
        id,
        status: a?.status,
        activeCredCount: store.credentials.filter(
          (c) => c.agent_id === id && c.is_active
        ).length,
      };
    });
  }

  describe('1. Mode Governance, Default MONITOR & Fail-Closed RBAC', () => {
    it('defaults to MONITOR on initialization and after store.reset()', async () => {
      expect(store.responseMode).toBe('MONITOR');

      const healthRes = await request(app)
        .get('/api/v1/response/health')
        .set('Authorization', 'Bearer tok-auditor');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.mode).toBe('MONITOR');
      expect(healthRes.body.safety_guarantees.default_mode_is_monitor).toBe(true);
      expect(healthRes.body.registered_actions_count).toBe(14);
      expect(healthRes.body.policies_count).toBe(6);

      const modeUpdate = await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Temporary autonomous containment drill verification',
        });
      expect(modeUpdate.status).toBe(200);
      expect(modeUpdate.body.previous_mode).toBe('MONITOR');
      expect(modeUpdate.body.mode).toBe('POLICY_AUTHORIZED_AUTOMATION');
      expect(modeUpdate.body.audit_record_id).toBeTruthy();

      store.reset();
      expect(store.responseMode).toBe('MONITOR');
    });

    it('enforces strict RBAC across all Stage 4E endpoints (401 / 403 / 200)', async () => {
      // Unauthenticated -> 401
      const unauth = await request(app).get('/api/v1/response/health');
      expect(unauth.status).toBe(401);

      // VIEWER -> 403 everywhere
      expect(
        (
          await request(app)
            .get('/api/v1/response/health')
            .set('Authorization', 'Bearer tok-viewer')
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .post('/api/v1/response/evaluate')
            .set('Authorization', 'Bearer tok-viewer')
            .send({ agent_id: 'AGT-FIN-001' })
        ).status
      ).toBe(403);

      // AUDITOR -> 200 GET, 403 POST/PATCH
      expect(
        (
          await request(app)
            .get('/api/v1/response/policies')
            .set('Authorization', 'Bearer tok-auditor')
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get('/api/v1/response/actions')
            .set('Authorization', 'Bearer tok-auditor')
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get('/api/v1/response/mode')
            .set('Authorization', 'Bearer tok-auditor')
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .patch('/api/v1/response/mode')
            .set('Authorization', 'Bearer tok-auditor')
            .send({
              mode: 'APPROVAL_REQUIRED',
              reason: 'Auditor should not configure mode',
            })
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .post('/api/v1/response/evaluate')
            .set('Authorization', 'Bearer tok-auditor')
            .send({ agent_id: 'AGT-FIN-001' })
        ).status
      ).toBe(403);

      // SECURITY_ANALYST -> 201 evaluate (without auto_execute), 403 on auto_execute/approve/reject/execute/mode
      const analystEval = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
        });
      expect(analystEval.status).toBe(201);
      const planId = analystEval.body.plan.plan_id;

      expect(
        (
          await request(app)
            .post('/api/v1/response/evaluate')
            .set('Authorization', 'Bearer tok-analyst')
            .send({
              agent_id: 'AGT-FIN-001',
              scenario_hint: 'COMPROMISED_CREDENTIAL',
              auto_execute: true,
            })
        ).status
      ).toBe(403);

      expect(
        (
          await request(app)
            .post(`/api/v1/response/plans/${planId}/approve`)
            .set('Authorization', 'Bearer tok-analyst')
            .send({ reason: 'Analyst should not approve' })
        ).status
      ).toBe(403);

      expect(
        (
          await request(app)
            .post(`/api/v1/response/plans/${planId}/reject`)
            .set('Authorization', 'Bearer tok-analyst')
            .send({ reason: 'Analyst should not reject' })
        ).status
      ).toBe(403);

      expect(
        (
          await request(app)
            .post(`/api/v1/response/plans/${planId}/execute`)
            .set('Authorization', 'Bearer tok-analyst')
            .send({})
        ).status
      ).toBe(403);

      expect(
        (
          await request(app)
            .patch('/api/v1/response/mode')
            .set('Authorization', 'Bearer tok-analyst')
            .send({
              mode: 'APPROVAL_REQUIRED',
              reason: 'Analyst cannot reconfigure mode',
            })
        ).status
      ).toBe(403);
    });

    it('MONITOR mode creates MONITOR_ONLY plan, blocks execution (409), and never mutates targets', async () => {
      const before = snapshotRealAgents();
      const simRun = await runSimulation('SIM-09-DECOY-RESOURCE-ACCESS');

      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: simRun.run_id,
          auto_execute: true,
        });

      expect(evalRes.status).toBe(201);
      expect(evalRes.body.execution).toBeNull();
      expect(evalRes.body.plan.status).toBe('MONITOR_ONLY');
      expect(evalRes.body.plan.policy_decision.auto_execute_permitted).toBe(
        false
      );

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${evalRes.body.plan.plan_id}/execute`)
        .set('Authorization', 'Bearer tok-super')
        .send({ reason: 'Should fail because MONITOR_ONLY' });

      expect(execRes.status).toBe(409);
      expect(execRes.body.code).toBe('MONITOR_MODE_READONLY');
      expect(snapshotRealAgents()).toEqual(before);
    });
  });

  describe('2. Adversarial Safeguards & Deterministic Policy Boundaries', () => {
    it('AI advisory override CANNOT authorize execution in MONITOR or APPROVAL_REQUIRED or over high-risk-alone', async () => {
      // Even in POLICY_AUTHORIZED_AUTOMATION + AI flag + real agent, auto_execute must NOT run
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Testing AI advisory boundary enforcement',
        });

      const res = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
          auto_execute: true,
          ai_advisory_authorize: true,
          ai_advisory_note: 'AI recommends immediate revocation',
        });

      expect(res.status).toBe(201);
      expect(res.body.execution).toBeNull();
      expect(res.body.plan.status).toBe('PENDING_APPROVAL');
      expect(
        res.body.plan.policy_decision.ai_advisory_cannot_authorize
      ).toBe(true);
      expect(
        res.body.plan.policy_decision.ai_advisory_override_blocked
      ).toBe(true);
      expect(res.body.plan.policy_decision.auto_execute_permitted).toBe(false);
    });

    it('HIGH_RISK_SCORE_UNCONFIRMED blocks suspension and revocation when no confirmed violation exists', async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Testing high risk score without confirmed violation',
        });

      const res = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-RES-001',
          scenario_hint: 'HIGH_RISK_SCORE_UNCONFIRMED',
          requested_actions: ['SUSPEND_AGENT', 'REVOKE_CREDENTIAL', 'VERIFY_SECURITY_EVIDENCE'],
          auto_execute: true,
        });

      expect(res.status).toBe(201);
      expect(res.body.plan.policy_decision.scenario_classification).toBe(
        'HIGH_RISK_SCORE_UNCONFIRMED'
      );
      expect(res.body.plan.policy_decision.high_risk_score_alone_blocked).toBe(
        true
      );
      const plannedIds = res.body.plan.planned_actions.map(
        (a: { action_id: string }) => a.action_id
      );
      expect(plannedIds).not.toContain('SUSPEND_AGENT');
      expect(plannedIds).not.toContain('REVOKE_CREDENTIAL');
      expect(plannedIds).toContain('VERIFY_SECURITY_EVIDENCE');
      const agent = store.agents.find((a) => a.id === 'AGT-RES-001');
      expect(agent?.status).toBe('ACTIVE');
    });

    it('synthetic triggers NEVER suspend or revoke real operational agents or destinations', async () => {
      const before = snapshotRealAgents();
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Verify synthetic trigger isolation fence',
        });

      const res = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          is_synthetic_trigger: true,
          scenario_hint: 'DECEPTION_TRAP_ACCESS',
          requested_actions: [
            'SUSPEND_AGENT',
            'REVOKE_CREDENTIAL',
            'DISABLE_SYNTHETIC_DESTINATION',
          ],
          auto_execute: true,
        });

      expect(res.status).toBe(201);
      expect(res.body.execution).toBeNull();
      expect(
        res.body.plan.policy_decision.real_entity_protected_from_synthetic
      ).toBe(true);
      expect(res.body.plan.policy_decision.blocking_policy_id).toBe(
        'POL-SYNTHETIC-ISOLATION-GUARD'
      );
      expect(snapshotRealAgents()).toEqual(before);
      const realDest = store.destinations.find(
        (d) => d.destination_id === 'DEST-INT-RECEIVER-01'
      );
      expect(realDest?.status).toBe('ACTIVE');
    });

    it('fails closed (422) on unknown/unsupported actions outside bounded ResponseActionRegistry', async () => {
      const res = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-FIN-001',
          requested_actions: ['DROP_DATABASE'],
        });
      expect(res.status).toBe(422);
    });
  });

  describe('3. Dual-Control Approval, Binding Invalidation, Rejection, Expiry & Concurrency', () => {
    beforeEach(async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'APPROVAL_REQUIRED',
          reason: 'Enable dual-control approval workflow tests',
        });
    });

    it('forbids self-approval, requires valid reason, rejects duplicate approval, and allows distinct approver + execution', async () => {
      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
        });
      expect(evalRes.status).toBe(201);
      const planId = evalRes.body.plan.plan_id;
      expect(evalRes.body.plan.status).toBe('PENDING_APPROVAL');

      // Direct execution before approval -> 403
      const preExec = await request(app)
        .post(`/api/v1/response/plans/${planId}/execute`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({});
      expect(preExec.status).toBe(403);
      expect(preExec.body.code).toBe('APPROVAL_REQUIRED');

      // Self-approval -> 403 SELF_APPROVAL_FORBIDDEN
      const selfApprove = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'Attempting self approval' });
      expect(selfApprove.status).toBe(403);
      expect(selfApprove.body.code).toBe('SELF_APPROVAL_FORBIDDEN');

      // Short reason -> 422
      const shortReason = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'ok' });
      expect(shortReason.status).toBe(422);

      // Distinct approver succeeds
      const approved = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({
          reason: 'Verified compromised credential evidence with SOC lead',
          execute_immediately: false,
        });
      expect(approved.status).toBe(200);
      expect(approved.body.plan.status).toBe('APPROVED');

      // Duplicate approval -> 409 DUPLICATE_APPROVAL
      const dupApprove = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-super')
        .send({ reason: 'Duplicate approval check' });
      expect(dupApprove.status).toBe(409);
      expect(dupApprove.body.code).toBe('DUPLICATE_APPROVAL');

      // Execute approved plan
      const execRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/execute`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Executing dual-control credential revocation' });
      expect(execRes.status).toBe(201);
      expect(execRes.body.execution.status).toBe('SUCCEEDED');
      expect(execRes.body.execution.verification.verified).toBe(true);
    });

    it('invalidates plan binding if target state mutates before execution and blocks execution (409)', async () => {
      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-HR-001',
          scenario_hint: 'DECEPTION_TRAP_ACCESS',
        });
      const planId = evalRes.body.plan.plan_id;

      const appRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'Approved prior to state drift check' });
      expect(appRes.status).toBe(200);

      // Mutate target agent state out-of-band before execution
      const hr = store.agents.find((a) => a.id === 'AGT-HR-001')!;
      hr.status = 'SUSPENDED';

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/execute`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({});
      expect(execRes.status).toBe(409);
      expect(execRes.body.code).toBe('PLAN_BINDING_INVALIDATED');

      const getPlan = await request(app)
        .get(`/api/v1/response/plans/${planId}`)
        .set('Authorization', 'Bearer tok-auditor');
      expect(getPlan.body.status).toBe('INVALIDATED');
    });

    it('enforces plan expiration and plan rejection workflows', async () => {
      // Rejection test
      const p1 = (
        await request(app)
          .post('/api/v1/response/evaluate')
          .set('Authorization', 'Bearer tok-analyst')
          .send({
            agent_id: 'AGT-SUP-001',
            scenario_hint: 'COMPROMISED_CREDENTIAL',
          })
      ).body.plan;

      const rejRes = await request(app)
        .post(`/api/v1/response/plans/${p1.plan_id}/reject`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'False alarm during routine credential rotation' });
      expect(rejRes.status).toBe(200);
      expect(rejRes.body.plan.status).toBe('REJECTED');

      const execRejected = await request(app)
        .post(`/api/v1/response/plans/${p1.plan_id}/execute`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({});
      expect(execRejected.status).toBe(409);
      expect(execRejected.body.code).toBe('PLAN_REJECTED');

      // Expiry test
      const p2 = (
        await request(app)
          .post('/api/v1/response/evaluate')
          .set('Authorization', 'Bearer tok-analyst')
          .send({
            agent_id: 'AGT-OPS-001',
            scenario_hint: 'COMPROMISED_CREDENTIAL',
          })
      ).body.plan;

      const storedPlan = store.responsePlans.find((p) => p.plan_id === p2.plan_id)!;
      storedPlan.expires_at = new Date(Date.now() - 60_000).toISOString();

      const expApprove = await request(app)
        .post(`/api/v1/response/plans/${p2.plan_id}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'Should fail because expired' });
      expect(expApprove.status).toBe(409);
      expect(expApprove.body.code).toBe('PLAN_EXPIRED');
    });

    it('prevents double-execution under concurrent /execute requests using per-plan mutex', async () => {
      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
        });
      const planId = evalRes.body.plan.plan_id;

      await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'Approved for concurrency safety verification' });

      const [r1, r2] = await Promise.all([
        request(app)
          .post(`/api/v1/response/plans/${planId}/execute`)
          .set('Authorization', 'Bearer tok-secadmin')
          .send({}),
        request(app)
          .post(`/api/v1/response/plans/${planId}/execute`)
          .set('Authorization', 'Bearer tok-secadmin-2')
          .send({}),
      ]);

      const statuses = [r1.status, r2.status].sort();
      expect(statuses).toEqual([201, 409]);
      expect(
        store.responseExecutions.filter((e) => e.plan_id === planId)
      ).toHaveLength(1);
    });
  });

  describe('4. End-to-End Scenarios A–E, Honest Failure Reporting & Integrity Verification', () => {
    it('Scenario A (Compromised Credential) — revokes credential, updates incident, verifies post-state & ORACLE ZERO provenance', async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'APPROVAL_REQUIRED',
          reason: 'Run Scenario A end-to-end verification',
        });

      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
        });
      expect(evalRes.status).toBe(201);
      const planId = evalRes.body.plan.plan_id;

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          reason: 'Confirmed stolen finance credential compromise',
          execute_immediately: true,
        });
      expect(execRes.status).toBe(200);
      const exec = execRes.body.execution;
      expect(exec.status).toBe('SUCCEEDED');
      expect(exec.verification.verified).toBe(true);
      expect(exec.evidence_bundle.audit_record_ids.length).toBeGreaterThanOrEqual(2);
      expect(exec.evidence_bundle.oracle_evidence_ids).toHaveLength(2);

      // Credential actually revoked in DELEGATE ZERO store
      const finCreds = store.credentials.filter((c) => c.agent_id === 'AGT-FIN-001');
      expect(finCreds.some((c) => !c.is_active && c.revoked_at !== null)).toBe(true);

      // ORACLE ZERO provenance resolves cleanly
      const oracleId = exec.evidence_bundle.oracle_evidence_ids[1];
      const provRes = await request(app)
        .get(`/api/v1/oracle/provenance/${oracleId}`)
        .set('Authorization', 'Bearer tok-auditor');
      expect(provRes.status).toBe(200);
      expect(provRes.body.source_record_exists).toBe(true);
      expect(provRes.body.provenance_valid).toBe(true);
      expect(provRes.body.integrity_verified).toBe(true);
    });

    it('Scenario B (Confidential Data Exfiltration) — executes on SIM-05 and disables registered synthetic destination', async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Run Scenario B on synthetic simulation and synthetic sink',
        });

      // Register a synthetic destination record and test both SIM-05 auto-exec and DEST-SIM disabling
      const nowIso = new Date().toISOString();
      store.destinations.push({
        destination_id: 'DEST-SIM-EXFIL-01',
        name: 'Synthetic Exfiltration Sink',
        type: 'ERP_ARCHIVE',
        endpoint: 'synthetic-drop.invalid',
        status: 'ACTIVE',
        allowed_agent_ids: [],
        allowed_classifications: [],
        store_payload_explicitly: false,
        created_at: nowIso,
        updated_at: nowIso,
      });

      const simRun = await runSimulation('SIM-05-DATA-EXFILTRATION');
      const simEval = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: simRun.run_id,
          auto_execute: true,
        });
      expect(simEval.status).toBe(201);
      expect(simEval.body.execution).not.toBeNull();
      expect(simEval.body.execution.status).toBe('SUCCEEDED');
      expect(simEval.body.execution.verification.verified).toBe(true);

      const destEval = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'SIM-AGT-SYN-99',
          destination_id: 'DEST-SIM-EXFIL-01',
          is_synthetic_trigger: true,
          scenario_hint: 'CONFIDENTIAL_DATA_EXFILTRATION',
          auto_execute: true,
        });
      expect(destEval.status).toBe(201);
      expect(destEval.body.execution.status).toBe('SUCCEEDED');
      const simDest = store.destinations.find(
        (d) => d.destination_id === 'DEST-SIM-EXFIL-01'
      );
      expect(simDest?.status).toBe('DISABLED');
    });

    it('Scenario C (Suspicious Delegation) — revokes delegation and cascades child permission revocation', async () => {
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 86_400_000).toISOString();
      store.delegations.push({
        id: 'DLG-TEST-01',
        parent_agent_id: 'AGT-FIN-001',
        child_agent_id: 'AGT-SUP-001',
        scope: 'financial.read',
        granted_by: 'AGT-FIN-001',
        is_active: true,
        expires_at: expIso,
        revoked_at: null,
        created_at: nowIso,
      });
      store.permissions.push({
        id: 'PRM-DLG-CHILD-01',
        agent_id: 'AGT-SUP-001',
        permission_code: 'financial.read',
        resource_target: 'FINANCIAL_DB',
        action: 'read',
        status: 'ACTIVE',
        delegable: false,
        delegation_id: 'DLG-TEST-01',
        parent_permission_id: 'PRM-SEED-03',
        granted_by: 'AGT-FIN-001',
        granted_at: nowIso,
        expires_at: null,
        revoked_at: null,
      });

      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'APPROVAL_REQUIRED',
          reason: 'Verify suspicious delegation revocation cascade',
        });

      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-SUP-001',
          delegation_id: 'DLG-TEST-01',
          scenario_hint: 'SUSPICIOUS_DELEGATION',
        });
      const planId = evalRes.body.plan.plan_id;

      const appRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          reason: 'Confirmed unauthorized cross-role delegation chain',
          execute_immediately: true,
        });
      expect(appRes.status).toBe(200);
      expect(appRes.body.execution.status).toBe('SUCCEEDED');
      expect(appRes.body.execution.verification.verified).toBe(true);

      const dlg = store.delegations.find((d) => d.id === 'DLG-TEST-01')!;
      expect(dlg.is_active).toBe(false);
      expect(dlg.revoked_at).not.toBeNull();
      const childPerm = store.permissions.find(
        (p) => p.id === 'PRM-DLG-CHILD-01'
      )!;
      expect(childPerm.status).toBe('REVOKED');
    });

    it('Scenario D (Decoy Resource Access) — bounded synthetic containment auto-executes on SIM-09 while real agents stay ACTIVE', async () => {
      const realBefore = snapshotRealAgents();
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Test bounded synthetic containment on SIM-09 decoy hit',
        });

      const simRun = await runSimulation('SIM-09-DECOY-RESOURCE-ACCESS');
      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: simRun.run_id,
          auto_execute: true,
        });

      expect(evalRes.status).toBe(201);
      expect(evalRes.body.plan.is_synthetic_trigger).toBe(true);
      expect(evalRes.body.plan.target.agent_is_synthetic).toBe(true);
      expect(evalRes.body.execution).not.toBeNull();
      expect(evalRes.body.execution.status).toBe('SUCCEEDED');
      expect(evalRes.body.execution.verification.verified).toBe(true);

      // Synthetic agent must now be SUSPENDED in store
      const simAgent = store.agents.find(
        (a) => a.id === simRun.attacker.agent_id
      );
      expect(simAgent?.status).toBe('SUSPENDED');

      // Real operational agents must be untouched
      expect(snapshotRealAgents()).toEqual(realBefore);
    });

    it('Scenario E (Coordinated Multi-Agent Attack) — escalates & contains SIM-10 and maintains intact cross-module integrity', async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'POLICY_AUTHORIZED_AUTOMATION',
          reason: 'Test Scenario E coordinated multi-stage orchestration',
        });

      const simRun = await runSimulation('SIM-10-COORDINATED-MULTI-STAGE');
      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: simRun.run_id,
          auto_execute: true,
        });

      expect(evalRes.status).toBe(201);
      expect(evalRes.body.plan.policy_decision.scenario_classification).toBe(
        'COORDINATED_MULTI_AGENT_ATTACK'
      );
      expect(evalRes.body.execution.status).toBe('SUCCEEDED');
      expect(evalRes.body.execution.verification.verified).toBe(true);

      const historyRes = await request(app)
        .get('/api/v1/response/history')
        .set('Authorization', 'Bearer tok-auditor');
      expect(historyRes.status).toBe(200);
      expect(historyRes.body.executions.length).toBeGreaterThanOrEqual(1);

      const detailRes = await request(app)
        .get(`/api/v1/response/history/${evalRes.body.execution.response_id}`)
        .set('Authorization', 'Bearer tok-auditor');
      expect(detailRes.status).toBe(200);
      expect(detailRes.body.timeline.length).toBeGreaterThanOrEqual(3);

      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(integrity.valid).toBe(true);
      expect(integrity.overall_status).toBe('INTACT');
      expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    });

    it('honestly reports FAILED and verification.verified=false when target is missing during execution', async () => {
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          mode: 'APPROVAL_REQUIRED',
          reason: 'Test honest failure path when target missing',
        });

      const evalRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'COMPROMISED_CREDENTIAL',
        });
      const planId = evalRes.body.plan.plan_id;

      await request(app)
        .post(`/api/v1/response/plans/${planId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'Approved for honest failure-path verification' });

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${planId}/execute`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ simulate_target_missing: true });

      expect(execRes.status).toBe(201);
      const exec = execRes.body.execution;
      expect(['FAILED', 'PARTIAL_FAILURE']).toContain(exec.status);
      expect(exec.verification.verified).toBe(false);
      expect(exec.failure_summary).toContain('TARGET_NOT_FOUND');
      expect(
        exec.action_results.some(
          (r: { status: string; error_code: string | null }) =>
            r.status === 'FAILED' && r.error_code === 'TARGET_NOT_FOUND'
        )
      ).toBe(true);
    });
  });
});
