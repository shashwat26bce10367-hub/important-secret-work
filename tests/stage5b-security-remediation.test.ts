import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import {
  AiAdvisoryService,
  DEFAULT_INTELLIGENCE_AI_MODEL,
  resolveAiAdvisoryModel,
  setGoogleGenAiClientFactoryForTests,
  setIntelligenceAiGeneratorForTests,
} from '../server/services/intelligence/aiAdvisoryService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
import { ResponseVerificationService } from '../server/services/response/responseVerificationService.ts';
import { SecurityResponseOrchestrator } from '../server/services/response/securityResponseOrchestrator.ts';
import { TrustFabricStore } from '../server/store.ts';
import type { AttackScenarioId } from '../server/types.ts';
import {
  buildTemporalTelemetrySeries,
  computeHonestPosture,
} from '../src/utils/securityMetrics.ts';
import type { AutonomousAgent } from '../src/types/nexus.ts';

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
    uid: 'uid-super-5b',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-5b-1',
    email: 'secadmin1@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin One',
  },
  'tok-secadmin-2': {
    uid: 'uid-secadmin-5b-2',
    email: 'secadmin2@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin Two',
  },
  'tok-analyst': {
    uid: 'uid-analyst-5b',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
};

describe('Stage 5B — Advanced Security Remediation & Adversarial Hardening', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  const originalEnvSnapshot: Record<string, string | undefined> = {};

  function setEnvForTest(vars: Record<string, string | undefined>) {
    for (const [k, v] of Object.entries(vars)) {
      if (!(k in originalEnvSnapshot)) {
        originalEnvSnapshot[k] = process.env[k];
      }
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
  }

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
    setIntelligenceAiGeneratorForTests(null);
    setGoogleGenAiClientFactoryForTests(null);
    clearOperatorRoleOverridesForTests();
    for (const [k, v] of Object.entries(originalEnvSnapshot)) {
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
      delete originalEnvSnapshot[k];
    }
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

  // ---------------------------------------------------------------------------
  // ITEM 1: Causal PROOFLOOP correlation without historical fallback
  // ---------------------------------------------------------------------------
  describe('Item 1 — Stage 4E Causal PROOFLOOP Correlation', () => {
    it('correlates strictly by plan.target.request_id and ignores newer unrelated PROOFLOOP records', async () => {
      const sim = await runSimulation('SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS');
      const reqId = sim.evidence_refs.request_ids[0];
      expect(reqId).toBeTruthy();

      const matchingPl = store.proofLoopRecords.find(
        (r) => r.request_id === reqId
      );
      expect(matchingPl).toBeTruthy();

      // Add a newer unrelated gateway request + PROOFLOOP record
      const unrelatedEval = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'Verify unrelated newer PROOFLOOP record isolation',
          request_id: 'REQ-UNRELATED-5B-001',
        });
      expect(unrelatedEval.status).toBe(200);
      const unrelatedPl = store.proofLoopRecords.find(
        (r) => r.request_id === 'REQ-UNRELATED-5B-001'
      );
      expect(unrelatedPl).toBeTruthy();
      expect(unrelatedPl!.verification_id).not.toBe(matchingPl!.verification_id);

      // Switch to APPROVAL_REQUIRED to execute sim's plan
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-super')
        .send({ mode: 'APPROVAL_REQUIRED', reason: 'Test causal PROOFLOOP correlation.' });

      const evalPlan = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: sim.run_id,
          request_id: reqId,
          agent_id: sim.attacker.agent_id,
        });
      expect(evalPlan.status).toBe(201);

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${evalPlan.body.plan.plan_id}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Approve correlated plan', execute_immediately: true });
      expect(execRes.status).toBe(200);

      expect(execRes.body.execution.verification.proofloop_verification_id).toBe(
        matchingPl!.verification_id
      );
      expect(execRes.body.execution.verification.proofloop_verification_id).not.toBe(
        unrelatedPl!.verification_id
      );
    });

    it('unlinked plan (request_id: null) sets UNLINKED_OR_NOT_APPLICABLE instead of borrowing prior PROOFLOOP records', async () => {
      // Populate store with an unrelated prior PROOFLOOP record
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'Prior unrelated gateway evaluation',
          request_id: 'REQ-PRIOR-5B-002',
        });
      expect(gwRes.status).toBe(200);
      expect(store.proofLoopRecords.length).toBeGreaterThan(0);

      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-super')
        .send({ mode: 'APPROVAL_REQUIRED', reason: 'Test unlinked plan verification.' });

      const evalPlan = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          agent_id: 'AGT-RES-001',
          resource_code: 'FINANCIAL_DB',
          scenario_hint: 'CONFIDENTIAL_DATA_EXFILTRATION',
        });
      expect(evalPlan.status).toBe(201);
      expect(evalPlan.body.plan.target.request_id).toBeNull();

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${evalPlan.body.plan.plan_id}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Execute unlinked plan', execute_immediately: true });
      expect(execRes.status).toBe(200);

      const verif = execRes.body.execution.verification;
      expect(verif.proofloop_verification_id).toBeNull();
      expect(verif.proofloop_status).toBe('UNLINKED_OR_NOT_APPLICABLE');
      expect(verif.proofloop_reason).toContain('no causally linked gateway request_id');
      expect(execRes.body.execution.evidence_bundle.proofloop_verification_ids).toEqual([]);
      expect(verif.verified).toBe(true);
    });

    it('linked request_id with no PROOFLOOP record reports NOT_RUN cleanly', async () => {
      const sim = await runSimulation('SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS');
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-super')
        .send({ mode: 'APPROVAL_REQUIRED', reason: 'Test NOT_RUN request correlation.' });

      const evalPlan = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: sim.run_id,
          request_id: 'REQ-NO-PROOFLOOP-RECORD-999',
          agent_id: sim.attacker.agent_id,
        });
      expect(evalPlan.status).toBe(201);

      const execRes = await request(app)
        .post(`/api/v1/response/plans/${evalPlan.body.plan.plan_id}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Execute plan with unverified request', execute_immediately: true });
      expect(execRes.status).toBe(200);

      expect(execRes.body.execution.verification.proofloop_verification_id).toBeNull();
      expect(execRes.body.execution.verification.proofloop_status).toBe('NOT_RUN');
    });

    it('fails verification when linked PROOFLOOP record is INTEGRITY_ERROR', async () => {
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'Create real PROOFLOOP record to test INTEGRITY_ERROR handling',
          request_id: 'REQ-BROKEN-PL',
        });
      expect(gwRes.status).toBe(200);

      const linkedPl = store.proofLoopRecords.find(
        (r) => r.request_id === 'REQ-BROKEN-PL'
      )!;
      expect(linkedPl).toBeTruthy();
      linkedPl.verification_status = 'INTEGRITY_ERROR';

      const plan = {
        plan_id: 'RPL-FAKE-VERIFY',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        status: 'APPROVED' as const,
        mode_at_creation: 'APPROVAL_REQUIRED' as const,
        policy_version: 'v1',
        trigger_source: 'MANUAL_EVALUATION' as const,
        is_synthetic_trigger: true,
        target: {
          agent_id: null,
          agent_name: null,
          agent_is_synthetic: true,
          credential_id: null,
          delegation_id: null,
          destination_id: null,
          destination_is_synthetic: false,
          incident_id: null,
          simulation_run_id: null,
          anomaly_id: null,
          request_id: 'REQ-BROKEN-PL',
          resource_code: null,
          auxiliary_agent_ids: [],
        },
        target_state_snapshot: {
          agent_status: null,
          credential_active: null,
          delegation_active: null,
          destination_status: null,
          incident_status: null,
          incident_containment_status: null,
        },
        evidence_fingerprint: 'fp',
        binding_digest: 'bd',
        approval_binding_digest: 'bd',
        planned_actions: [],
        policy_decision: {
          decision_authority: 'DETERMINISTIC_POLICY_ENGINE' as const,
          mode_evaluated: 'APPROVAL_REQUIRED' as const,
          eligibility_passed: true,
          requires_approval: true,
          auto_execute_permitted: false,
          scenario_classification: 'CONFIDENTIAL_DATA_EXFILTRATION' as const,
          matched_policy_ids: ['P1'],
          permitting_policy_id: 'P1',
          blocking_policy_id: null,
          high_risk_score_alone_blocked: false,
          real_entity_protected_from_synthetic: false,
          ai_advisory_cannot_authorize: true as const,
          ai_advisory_override_blocked: false,
          rationale: 'test',
          why_selected: [],
          why_rejected: [],
          signals_observed: {
            threat_signals: [],
            anomaly_categories: [],
            contextual_risk_score: 90,
            behavioral_risk_score: 80,
            phantomnet_risk_score: 80,
            confirmed_violation: true,
            confirmed_decoy_access: false,
            confirmed_compromised_credential: false,
            confirmed_impersonation: false,
            confirmed_exfiltration: true,
            confirmed_delegation_abuse: false,
            confirmed_coordinated_attack: false,
          },
        },
        ai_advisory_note: null,
        requested_by_actor: 'op1',
        requested_by_key: 'k1',
        approved_by_actor: 'op2',
        approved_by_key: 'k2',
        approved_at: new Date().toISOString(),
        approval_reason: 'ok',
        rejected_by_actor: null,
        rejected_at: null,
        rejection_reason: null,
        invalidation_reason: null,
        execution_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
      };

      const result = ResponseVerificationService.verifyPostExecution(
        store,
        plan,
        [],
        null
      );
      expect(result.proofloop_verification_id).toBe(linkedPl.verification_id);
      expect(result.proofloop_status).toBe('INTEGRITY_ERROR');
      expect(result.verified).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // ITEM 2: Stage 4F Demo Mode Isolation
  // ---------------------------------------------------------------------------
  describe('Item 2 — Stage 4F Global store.responseMode Isolation', () => {
    it('does not mutate store.responseMode during or after POLICY_AUTHORIZED_AUTOMATION and APPROVAL_REQUIRED runs', async () => {
      expect(store.responseMode).toBe('MONITOR');

      // Step-by-step start in POLICY_AUTHORIZED_AUTOMATION
      const startAuto = await request(app)
        .post('/api/v1/demo/start')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          step_by_step: true,
        });
      expect(startAuto.status).toBe(201);
      expect(store.responseMode).toBe('MONITOR');

      // Concurrent response evaluate uses real global MONITOR mode, NOT demo's mode
      const sim = await runSimulation('SIM-05-DATA-EXFILTRATION');
      const concurrentEval = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          simulation_run_id: sim.run_id,
          agent_id: sim.attacker.agent_id,
          auto_execute: true,
        });
      expect(concurrentEval.status).toBe(201);
      expect(concurrentEval.body.plan.mode_at_creation).toBe('MONITOR');
      expect(concurrentEval.body.plan.status).toBe('MONITOR_ONLY');
      expect(concurrentEval.body.execution).toBeNull();

      // Advance remaining stages
      const runId = startAuto.body.run_id as string;
      for (let i = 0; i < 14; i++) {
        const adv = await request(app)
          .post(`/api/v1/demo/runs/${runId}/advance`)
          .set('Authorization', 'Bearer tok-secadmin')
          .send({});
        expect(adv.status).toBe(200);
        expect(store.responseMode).toBe('MONITOR');
        if (adv.body.status === 'COMPLETED' || adv.body.status === 'AWAITING_APPROVAL') {
          break;
        }
      }

      // Reset & run in APPROVAL_REQUIRED
      await request(app)
        .post('/api/v1/demo/reset')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({});

      const startApproval = await request(app)
        .post('/api/v1/demo/start')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
          response_mode: 'APPROVAL_REQUIRED',
          step_by_step: true,
        });
      expect(startApproval.status).toBe(201);
      expect(store.responseMode).toBe('MONITOR');

      await request(app)
        .post(`/api/v1/demo/runs/${startApproval.body.run_id as string}/stop`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({});
      expect(store.responseMode).toBe('MONITOR');
    });
  });

  // ---------------------------------------------------------------------------
  // ITEM 3: Real Dual-Control Separation & Binding Integrity
  // ---------------------------------------------------------------------------
  describe('Item 3 — Stage 4F/4E Separation of Duties & Approval Binding', () => {
    it('enforces distinct second-operator approval even when auto_approve_synthetic=true in APPROVAL_REQUIRED demo', async () => {
      const startRes = await request(app)
        .post('/api/v1/demo/start')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
          response_mode: 'APPROVAL_REQUIRED',
          auto_approve_synthetic: true,
          step_by_step: false,
        });
      expect(startRes.status).toBe(201);
      const run = startRes.body;
      expect(run.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_PENDING');
      expect(run.response_summary?.synthetic_containment_applied).toBe(false);
      expect(run.response_plan_id).toBeTruthy();
      const pendingPlan = store.responsePlans.find(
        (p) => p.plan_id === run.response_plan_id
      )!;
      expect(pendingPlan.status).toBe('PENDING_APPROVAL');

      // Same operator attempting self-approval is rejected 403
      const selfApproveRes = await request(app)
        .post(`/api/v1/demo/runs/${run.run_id}/approve-response`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          reason: 'Attempting self-approval from starter operator',
        });
      expect(selfApproveRes.status).toBe(403);
      expect(selfApproveRes.body.code).toBe('SELF_APPROVAL_FORBIDDEN');

      // Second independent SECURITY_ADMIN approves & executes cleanly
      const secondApproveRes = await request(app)
        .post(`/api/v1/demo/runs/${run.run_id}/approve-response`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({
          reason: 'Independent dual-control approval',
        });
      expect(secondApproveRes.status).toBe(200);
      expect(secondApproveRes.body.status).toBe('COMPLETED');
      expect(secondApproveRes.body.verdict.outcome).toBe(
        'ATTACK_CONTAINED_AND_VERIFIED'
      );

      const plan = store.responsePlans.find(
        (p) => p.plan_id === run.response_plan_id
      )!;
      expect(plan.requested_by_actor).not.toBe(plan.approved_by_actor);
      expect(plan.requested_by_key).not.toBe(plan.approved_by_key);
      expect(plan.approval_binding_digest).toBe(plan.binding_digest);
    });

    it('rejects execution if plan action parameters or copied approval_binding_digest are tampered', async () => {
      const sim = await runSimulation('SIM-05-DATA-EXFILTRATION');
      await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer tok-super')
        .send({ mode: 'APPROVAL_REQUIRED', reason: 'Test approval binding.' });

      const planARes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ simulation_run_id: sim.run_id, agent_id: sim.attacker.agent_id });
      expect(planARes.status).toBe(201);
      const planAId = planARes.body.plan.plan_id;

      await request(app)
        .post(`/api/v1/response/plans/${planAId}/approve`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Approve Plan A', execute_immediately: false });

      // Create Plan B and copy Plan A's approval_binding_digest onto Plan B (anti-replay check)
      const planBRes = await request(app)
        .post('/api/v1/response/evaluate')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ simulation_run_id: sim.run_id, agent_id: sim.attacker.agent_id });
      const planA = store.responsePlans.find((p) => p.plan_id === planAId)!;
      const planB = store.responsePlans.find(
        (p) => p.plan_id === planBRes.body.plan.plan_id
      )!;
      planB.status = 'APPROVED';
      planB.approved_by_actor = planA.approved_by_actor;
      planB.approved_by_key = planA.approved_by_key;
      planB.approval_binding_digest = planA.approval_binding_digest;

      const execReplay = await request(app)
        .post(`/api/v1/response/plans/${planB.plan_id}/execute`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Attempt replayed approval digest' });
      expect(execReplay.status).toBe(409);
      expect(execReplay.body.code).toBe('PLAN_BINDING_INVALIDATED');

      // Also tamper Plan A action parameters post-approval
      planA.planned_actions[0].parameters = {
        ...planA.planned_actions[0].parameters,
        tampered: true,
      };
      const execTampered = await request(app)
        .post(`/api/v1/response/plans/${planAId}/execute`)
        .set('Authorization', 'Bearer tok-secadmin-2')
        .send({ reason: 'Attempt tampered action execute' });
      expect(execTampered.status).toBe(409);
      expect(execTampered.body.code).toBe('PLAN_BINDING_INVALIDATED');
    });
  });

  // ---------------------------------------------------------------------------
  // ITEM 4: Gemini AI Advisory Hardening
  // ---------------------------------------------------------------------------
  describe('Item 4 — Gemini AI Advisory Config, SDK Validation & Redaction', () => {
    function buildSampleContext() {
      return {
        subject_id: 'AGT-HR-001',
        subject_name: 'HR Agent (Bearer eyJhbGciOi.fake.token tf_live_secret_123)',
        contextual_risk: {
          subject_type: 'AGENT' as const,
          subject_id: 'AGT-HR-001',
          subject_name: 'HR Agent',
          score: 82,
          level: 'HIGH' as const,
          confidence: 0.9,
          confidence_basis: 'Multi-module corroboration AIzaSyDummySecret12345',
          decision_authority: 'DETERMINISTIC_ENGINE' as const,
          authoritative_agent_status: 'ACTIVE' as const,
          containment_active: false,
          phantomnet_base_score: 70,
          modules_observed: ['DATASHADOW', 'PHANTOMNET'] as ('DATASHADOW' | 'PHANTOMNET')[],
          factors: [],
          calculated_at: new Date().toISOString(),
          evaluated_at: new Date().toISOString(),
          is_synthetic_demo: false,
        },
        suspicion_explanation: {
          is_suspicious: true,
          suspicion_level: 'HIGH' as const,
          primary_reason: 'Attempted unauthorized export.',
          contributing_evidence: [],
          policy_violations: ['DS-CONF-01'],
          modules_corroborating: ['DATASHADOW' as const],
          source_origin: 'DETERMINISTIC_RULE_ENGINE' as const,
          decision_authority: 'DETERMINISTIC_ENGINE' as const,
        },
        unusual_patterns: [],
        deterministic_recommendations: [],
        contains_synthetic_demo_data: false,
      };
    }

    it('defaults to gemini-4-hydrogen and succeeds via SDK client hook with secret redaction', async () => {
      setEnvForTest({
        TRUSTFABRIC_AI_MODEL: undefined,
        GEMINI_MODEL: undefined,
        GEMINI_API_KEY: 'test-gemini-key-for-hook',
      });
      expect(resolveAiAdvisoryModel()).toEqual({
        valid: true,
        model: DEFAULT_INTELLIGENCE_AI_MODEL,
        error: null,
      });

      let capturedModel = '';
      let capturedPrompt = '';
      setGoogleGenAiClientFactoryForTests(() => ({
        models: {
          generateContent: async ({ model, contents }) => {
            capturedModel = model;
            capturedPrompt = contents;
            return {
              text: JSON.stringify({
                executive_summary:
                  'Blocked export token Bearer secret.abc.123 on AGT-HR-001.',
                suspicion_narrative:
                  'Repeated export attempt containing key tf_admin_topsecret99.',
                attack_hypothesis: 'Data staging toward external endpoint.',
                prioritized_recommendations: [
                  {
                    action: 'Suspend credential tf_live_leaked77',
                    rationale: 'Prevent further AIzaFakeKeyLeak123456 abuse.',
                    target_module: 'DELEGATE_ZERO',
                    urgency: 'IMMEDIATE',
                  },
                ],
                limitations_and_caveats: ['Advisory only.'],
              }),
            };
          },
        },
      }));

      const env = await AiAdvisoryService.generateAdvisory(buildSampleContext());
      expect(capturedModel).toBe('gemini-4-hydrogen');
      expect(capturedPrompt).not.toContain('eyJhbGciOi');
      expect(capturedPrompt).not.toContain('tf_live_secret_123');
      expect(capturedPrompt).not.toContain('AIzaSyDummySecret12345');

      expect(env.status).toBe('GENERATED');
      expect(env.can_override_deterministic_decision).toBe(false);
      expect(env.advisory?.executive_summary).toContain('Bearer [REDACTED]');
      expect(env.advisory?.suspicion_narrative).toContain('[REDACTED_KEY]');
      expect(env.advisory?.prioritized_recommendations[0].rationale).toContain(
        '[REDACTED_API_KEY]'
      );

      // Verify SecurityResponseOrchestrator deterministic safeguard ignores AI note override attempts
      const evalPlan = await SecurityResponseOrchestrator.evaluate(
        store,
        {
          agent_id: 'AGT-FIN-001',
          scenario_hint: 'HIGH_RISK_SCORE_UNCONFIRMED',
          auto_execute: true,
          ai_advisory_note: 'AI recommends FORCE_SUSPEND immediately',
        },
        { actorLabel: 'secadmin1', actorKey: 'uid-secadmin-5b-1' },
        { modeOverride: 'POLICY_AUTHORIZED_AUTOMATION' }
      );
      expect(evalPlan.execution).toBeNull();
      expect(evalPlan.plan.policy_decision.auto_execute_permitted).toBe(false);
      expect(evalPlan.plan.status).toBe('PENDING_APPROVAL');
    });

    it('supports valid TRUSTFABRIC_AI_MODEL override and rejects deprecated/malformed models & malformed JSON', async () => {
      setEnvForTest({
        TRUSTFABRIC_AI_MODEL: 'gemini-2.5-flash',
        GEMINI_API_KEY: 'test-gemini-key',
      });
      expect(resolveAiAdvisoryModel()).toEqual({
        valid: true,
        model: 'gemini-2.5-flash',
        error: null,
      });

      // Deprecated model rejected cleanly
      setEnvForTest({ TRUSTFABRIC_AI_MODEL: 'gemini-2.0-flash' });
      const depEnv = await AiAdvisoryService.generateAdvisory(buildSampleContext());
      expect(depEnv.status).toBe('UPSTREAM_ERROR');
      expect(depEnv.advisory).toBeNull();
      expect(depEnv.error_detail).toContain('deprecated');

      // Malformed JSON rejected cleanly
      setEnvForTest({ TRUSTFABRIC_AI_MODEL: 'gemini-4-hydrogen' });
      setGoogleGenAiClientFactoryForTests(() => ({
        models: {
          generateContent: async () => ({
            text: JSON.stringify({ executive_summary: 'Only one field' }),
          }),
        },
      }));
      const badJsonEnv = await AiAdvisoryService.generateAdvisory(buildSampleContext());
      expect(badJsonEnv.status).toBe('UPSTREAM_ERROR');
      expect(badJsonEnv.advisory).toBeNull();
      expect(badJsonEnv.error_detail).toContain('malformed advisory JSON');

      // Missing API key returns UNAVAILABLE_NO_API_KEY and strict_ai=true returns 503
      setEnvForTest({ GEMINI_API_KEY: '' });
      const noKeyEnv = await AiAdvisoryService.generateAdvisory(buildSampleContext());
      expect(noKeyEnv.status).toBe('UNAVAILABLE_NO_API_KEY');
      expect(noKeyEnv.advisory).toBeNull();

      const strictRes = await request(app)
        .post('/api/v1/intelligence/explain')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          agent_id: 'AGT-HR-001',
          use_ai: true,
          strict_ai: true,
        });
      expect(strictRes.status).toBe(503);
    });
  });

  // ---------------------------------------------------------------------------
  // ITEM 6: DATASHADOW Decoy Mutation Integrity
  // ---------------------------------------------------------------------------
  describe('Item 6 — DATASHADOW Decoy Immutability & Tripwire Preservation', () => {
    it('blocks decoy mutation via datashadow/classify and PATCH /resources with 409 while preserving gateway decoy detection', async () => {
      const initialDecoys = JSON.stringify(store.decoys);
      const beforeAuditLen = store.auditRecords.length;

      // Attempt classify on FINANCE_DECOY_LEDGER
      const classifyRes = await request(app)
        .post('/api/v1/datashadow/classify')
        .set('Authorization', 'Bearer tok-super')
        .send({
          resource_code: 'FINANCE_DECOY_LEDGER',
          classification: 'PUBLIC',
          restrictions: 'none',
        });
      expect(classifyRes.status).toBe(409);
      expect(classifyRes.body.code).toBe('DECOY_IMMUTABLE_ASSET');
      expect(JSON.stringify(store.decoys)).toBe(initialDecoys);

      // Attempt PATCH /resources/:resourceId using decoy ID and decoy code
      const patchById = await request(app)
        .patch('/api/v1/resources/DCY-FIN-001')
        .set('Authorization', 'Bearer tok-super')
        .send({ classification: 'PUBLIC', is_active: false });
      expect(patchById.status).toBe(409);
      expect(patchById.body.code).toBe('DECOY_IMMUTABLE_ASSET');

      const patchByCode = await request(app)
        .patch('/api/v1/resources/FINANCE_DECOY_LEDGER')
        .set('Authorization', 'Bearer tok-super')
        .send({ classification: 'PUBLIC' });
      expect(patchByCode.status).toBe(409);
      expect(patchByCode.body.code).toBe('DECOY_IMMUTABLE_ASSET');
      expect(JSON.stringify(store.decoys)).toBe(initialDecoys);

      const newAudits = store.auditRecords.slice(beforeAuditLen);
      expect(
        newAudits.filter((a) => a.policy_id === 'DATASHADOW-DECOY-IMMUTABLE').length
      ).toBe(3);

      // Legitimate non-decoy resource still updates cleanly
      const legitimateRes = await request(app)
        .post('/api/v1/datashadow/classify')
        .set('Authorization', 'Bearer tok-super')
        .send({
          resource_code: 'EMPLOYEE_DB',
          classification: 'CONFIDENTIAL',
        });
      expect(legitimateRes.status).toBe(200);
      expect(legitimateRes.body.classification).toBe('CONFIDENTIAL');

      // Gateway decoy access detection still triggers DENY & deception tripwire
      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
      const gwDecoy = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('Authorization', 'Bearer tok-analyst')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Verify decoy tripwire still triggers after immutable check',
          request_id: 'REQ-5B-DECOY-CHECK-01',
        });
      expect(gwDecoy.status).toBe(200);
      expect(gwDecoy.body.decision).toBe('DENY');
      expect(gwDecoy.body.policy_triggered).toBe('POL-DECOY');
      expect(gwDecoy.body.module_statuses.PHANTOMNET).toBe('DECOY_TRIPPED');
      expect(String(gwDecoy.body.reason || '')).toMatch(/decoy/i);
    });
  });

  // ---------------------------------------------------------------------------
  // ITEMS 7, 8, 9: Real Telemetry Series, Honest Posture, Offline Read-Only Honesty
  // ---------------------------------------------------------------------------
  describe('Items 7, 8 & 9 — Telemetry Series, Honest Posture & Offline Read-Only Guards', () => {
    it('builds chronological buckets strictly from observed backend events and returns empty when none exist', () => {
      const emptySeries = buildTemporalTelemetrySeries({
        unifiedEvents: [],
        auditRecords: [],
        incidents: [],
        attackRuns: [],
      });
      expect(emptySeries.hasEvents).toBe(false);
      expect(emptySeries.buckets).toEqual([]);

      const populated = buildTemporalTelemetrySeries({
        unifiedEvents: [
          {
            event_id: 'EVT-1',
            source_module: 'DATASHADOW',
            source_collection: 'audit',
            source_record_id: 'A1',
            event_type: 'Gateway',
            timestamp: '2026-11-23T01:00:00Z',
            request_id: 'R1',
            agent_id: 'AGT-RES-001',
            agent_name: 'Research',
            resource_code: 'PUBLIC_REPORTS',
            action: 'read',
            destination: null,
            deterministic_decision: 'ALLOW',
            severity: 'INFO',
            signal_tags: [],
            summary: 'ok',
            evidence_refs: {
              request_id: 'R1',
              audit_record_id: 'A1',
              audit_sha256: 'abc',
              proofloop_verification_id: null,
              proofloop_status: null,
              proofloop_digest: null,
              oracle_evidence_id: null,
              incident_id: null,
            },
            is_synthetic_demo: false,
          },
          {
            event_id: 'EVT-2',
            source_module: 'PHANTOMNET',
            source_collection: 'incidents',
            source_record_id: 'I1',
            event_type: 'Sim Attack',
            timestamp: '2026-11-23T03:00:00Z',
            request_id: 'R2',
            agent_id: 'SIM-AGT-1',
            agent_name: 'Sim',
            resource_code: 'FINANCE_DECOY_LEDGER',
            action: 'read',
            destination: null,
            deterministic_decision: 'DENY',
            severity: 'CRITICAL',
            signal_tags: [],
            summary: 'decoy',
            evidence_refs: {
              request_id: 'R2',
              audit_record_id: 'A2',
              audit_sha256: 'def',
              proofloop_verification_id: null,
              proofloop_status: null,
              proofloop_digest: null,
              oracle_evidence_id: null,
              incident_id: 'I1',
            },
            is_synthetic_demo: true,
          },
        ],
        bucketCount: 4,
      });

      expect(populated.hasEvents).toBe(true);
      expect(populated.totalEvents).toBe(2);
      expect(populated.totalLive).toBe(1);
      expect(populated.totalSynthetic).toBe(1);
      expect(populated.totalAuthorized).toBe(1);
      expect(populated.totalBlocked).toBe(1);
      expect(populated.buckets.length).toBe(4);
    });

    it('computes honest posture without artificial 25% floor and returns N/A when offline or empty', () => {
      const sampleAgent: AutonomousAgent = {
        id: 'AGT-TEST-1',
        name: 'Low Trust Agent',
        role: 'Operations',
        model: 'gemini-4-hydrogen',
        did: 'did:tf:1',
        status: 'quarantined',
        riskLevel: 'critical',
        trustScore: 10,
        delegationDepth: 1,
        delegator: 'Root',
        permissions: [],
        connectedResources: [],
        publicKeyFingerprint: 'SHA256:00',
        lastVerified: 'now',
        actionsPerMin: 5,
        dataVolumeMb: 1,
        anomalyDrift: 0.9,
        position: [0, 0, 0],
        activities: [],
      };

      const offline = computeHonestPosture({
        backendConnected: false,
        agents: [sampleAgent],
      });
      expect(offline.score).toBeNull();
      expect(offline.displayValue).toBe('N/A');

      const empty = computeHonestPosture({
        backendConnected: true,
        agents: [],
      });
      expect(empty.score).toBeNull();
      expect(empty.displayValue).toBe('N/A');

      // Score can drop honestly below 25 down to 0
      const lowLive = computeHonestPosture({
        backendConnected: true,
        agents: [sampleAgent],
      });
      expect(lowLive.score).toBe(4); // 10 avg - 6 flagged penalty
      expect(lowLive.score).toBeLessThan(25);
      expect(lowLive.factors.some((f) => f.label.includes('Flagged Agents'))).toBe(true);
    });

    it('verifies frontend views contain no fake TEMPORAL_SERIES, local key rotation, offline policy evaluation, or fake integration toggles', () => {
      const root = process.cwd();
      const analyticsSrc = fs.readFileSync(
        path.join(root, 'src/components/views/AnalyticsView.tsx'),
        'utf-8'
      );
      const identitySrc = fs.readFileSync(
        path.join(root, 'src/components/views/IdentityCoreView.tsx'),
        'utf-8'
      );
      const policySrc = fs.readFileSync(
        path.join(root, 'src/components/views/PolicyArchitectView.tsx'),
        'utf-8'
      );
      const configSrc = fs.readFileSync(
        path.join(root, 'src/components/views/SystemConfigView.tsx'),
        'utf-8'
      );
      const appSrc = fs.readFileSync(path.join(root, 'src/App.tsx'), 'utf-8');

      expect(analyticsSrc).not.toContain('TEMPORAL_SERIES');
      expect(identitySrc).not.toContain('onRotateKey');
      expect(policySrc).not.toContain('localTestResult');
      expect(policySrc).not.toContain('Default TrustFabric Fallback');
      expect(configSrc).not.toContain('toggleIntegration');
      expect(appSrc).not.toContain('handleRotateKey');
      expect(appSrc).not.toContain('Math.max(\n          25');
    });
  });

  // ---------------------------------------------------------------------------
  // ITEM 10: /health Dynamic MFA Readiness & Production CSP / CORS Headers
  // ---------------------------------------------------------------------------
  describe('Item 10 — /health Dynamic MFA Status & Production Header Hardening', () => {
    it('/health returns dynamic mfa_status and structured mfa_readiness metadata', async () => {
      const res = await request(app).get('/api/v1/health');
      expect(res.status).toBe(200);
      expect(res.body.mfa_status).toBe('NOT_CONFIGURED');
      expect(res.body.mfa_readiness).toEqual(
        expect.objectContaining({
          status: 'NOT_CONFIGURED',
          enrolled: false,
          enforcement_supported: false,
        })
      );
    });

    it('omits unsafe-inline from production CSP script-src and omits X-Admin-Key from production CORS Allow-Headers', async () => {
      setEnvForTest({
        NODE_ENV: 'production',
        TRUSTFABRIC_ENV: 'production',
        TRUSTFABRIC_ADMIN_KEY: 'prod_strong_admin_secret_value_0123456789_abcdef',
        TRUSTFABRIC_SESSION_SECRET: 'prod_strong_hmac_secret_value_0123456789_abcdef',
        TRUSTFABRIC_CORS_ORIGINS: 'https://nexus-prod.example.com',
      });

      const prodStore = new TrustFabricStore();
      const { app: prodApp } = createSecurityApiApp({ store: prodStore, seed: true });

      const preflight = await request(prodApp)
        .options('/api/v1/health')
        .set('Origin', 'https://nexus-prod.example.com');
      expect(preflight.status).toBe(204);

      const csp = String(preflight.headers['content-security-policy'] || '');
      const scriptDirective = csp
        .split(';')
        .map((s) => s.trim())
        .find((s) => s.startsWith('script-src'));
      expect(scriptDirective).toBeTruthy();
      expect(scriptDirective).not.toContain("'unsafe-inline'");

      const allowHeaders = String(
        preflight.headers['access-control-allow-headers'] || ''
      );
      expect(allowHeaders).not.toContain('X-Admin-Key');
      expect(allowHeaders).toContain('Authorization');
    });
  });
});
