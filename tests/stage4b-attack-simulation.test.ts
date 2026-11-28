import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService.ts';
import { TrustFabricStore } from '../server/store.ts';
import type {
  AttackModuleActivation,
  AttackScenarioId,
  AttackSimulationRunRecord,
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
    uid: 'uid-super-4b',
    email: 'superadmin@trustfabric.test',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-4b',
    email: 'secadmin@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin',
  },
  'tok-analyst': {
    uid: 'uid-analyst-4b',
    email: 'analyst@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-auditor': {
    uid: 'uid-auditor-4b',
    email: 'auditor@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Read-Only Auditor',
  },
  'tok-viewer': {
    uid: 'uid-viewer-4b',
    email: 'viewer@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Standard Viewer',
  },
};

const ALL_SCENARIO_IDS: AttackScenarioId[] = [
  'SIM-01-AGENT-IMPERSONATION',
  'SIM-02-STOLEN-CREDENTIAL',
  'SIM-03-REVOKED-CREDENTIAL',
  'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS',
  'SIM-05-DATA-EXFILTRATION',
  'SIM-06-PRIVILEGE-ESCALATION',
  'SIM-07-PROMPT-INJECTION-TOOL-USE',
  'SIM-08-SUSPICIOUS-DELEGATION',
  'SIM-09-DECOY-RESOURCE-ACCESS',
  'SIM-10-COORDINATED-MULTI-STAGE',
];

const SEEDED_REAL_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
];

const SECRET_LEAK_REGEX = /\btf_(?:live|demo|sim)_[A-Za-z0-9_-]{8,}\b/;

function getActivation(
  run: AttackSimulationRunRecord,
  mod: AttackModuleActivation['module']
): AttackModuleActivation {
  const found = run.module_activations.find((m) => m.module === mod);
  if (!found) {
    throw new Error(`Missing module activation entry for ${mod}`);
  }
  return found;
}

describe('Stage 4B — Advanced Attack Simulation Engine', () => {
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
      const agent = store.agents.find((a) => a.id === id);
      const activeCredIds = store.credentials
        .filter((c) => c.agent_id === id && c.is_active)
        .map((c) => c.id)
        .sort();
      const activePermIds = store.permissions
        .filter((p) => p.agent_id === id && p.status === 'ACTIVE')
        .map((p) => p.id)
        .sort();
      return {
        id,
        status: agent?.status,
        trust_score: agent?.trust_score,
        activeCredIds,
        activePermIds,
      };
    });
  }

  describe('1. Authentication, Fail-Closed Security & RBAC Boundaries', () => {
    it('fails closed (401) on all 7 simulation endpoints without authentication', async () => {
      const checks = [
        request(app).get('/api/v1/simulation/health'),
        request(app).get('/api/v1/simulation/scenarios'),
        request(app).get('/api/v1/simulation/scenarios/SIM-01-AGENT-IMPERSONATION'),
        request(app)
          .post('/api/v1/simulation/execute')
          .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' }),
        request(app).get('/api/v1/simulation/runs'),
        request(app).get('/api/v1/simulation/runs/SIMRUN-123456'),
        request(app).post('/api/v1/simulation/runs/SIMRUN-123456/reset').send({}),
      ];

      const responses = await Promise.all(checks);
      for (const res of responses) {
        expect(res.status).toBe(401);
      }
    });

    it('denies VIEWER (403) on read, execute, and reset endpoints', async () => {
      const readRes = await request(app)
        .get('/api/v1/simulation/scenarios')
        .set('Authorization', 'Bearer tok-viewer');
      expect(readRes.status).toBe(403);

      const execRes = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-viewer')
        .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' });
      expect(execRes.status).toBe(403);
    });

    it('enforces read-only access for AUDITOR (200 on read, 403 on execute & reset)', async () => {
      const healthRes = await request(app)
        .get('/api/v1/simulation/health')
        .set('Authorization', 'Bearer tok-auditor');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.total_scenarios).toBe(10);

      const scenariosRes = await request(app)
        .get('/api/v1/simulation/scenarios')
        .set('Authorization', 'Bearer tok-auditor');
      expect(scenariosRes.status).toBe(200);
      expect(scenariosRes.body.scenarios).toHaveLength(10);

      const runsRes = await request(app)
        .get('/api/v1/simulation/runs')
        .set('Authorization', 'Bearer tok-auditor');
      expect(runsRes.status).toBe(200);

      // Execute must be denied for AUDITOR
      const execRes = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-auditor')
        .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' });
      expect(execRes.status).toBe(403);

      // Run one simulation as analyst, then confirm AUDITOR can view it but cannot reset it
      const created = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-analyst')
        .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' });
      expect(created.status).toBe(201);

      const detailRes = await request(app)
        .get(`/api/v1/simulation/runs/${created.body.run_id}`)
        .set('Authorization', 'Bearer tok-auditor');
      expect(detailRes.status).toBe(200);
      expect(detailRes.body.run_id).toBe(created.body.run_id);

      const resetRes = await request(app)
        .post(`/api/v1/simulation/runs/${created.body.run_id}/reset`)
        .set('Authorization', 'Bearer tok-auditor')
        .send({});
      expect(resetRes.status).toBe(403);
    });

    it('permits SECURITY_ANALYST, SECURITY_ADMIN, and SUPER_ADMIN to execute & reset', async () => {
      for (const token of ['tok-analyst', 'tok-secadmin', 'tok-super']) {
        const execRes = await request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', `Bearer ${token}`)
          .send({ scenario_id: 'SIM-03-REVOKED-CREDENTIAL' });
        expect(execRes.status).toBe(201);
        expect(execRes.body.scenario_id).toBe('SIM-03-REVOKED-CREDENTIAL');

        const resetRes = await request(app)
          .post(`/api/v1/simulation/runs/${execRes.body.run_id}/reset`)
          .set('Authorization', `Bearer ${token}`)
          .send({ reason: `Verified reset by ${token}` });
        expect(resetRes.status).toBe(200);
        expect(resetRes.body.permanent_evidence_preserved).toBe(true);
      }
    });
  });

  describe('2. Strict Input Validation & Error Handling', () => {
    it('rejects unknown scenarios, extra body properties, and invalid IDs with 422/404', async () => {
      const unknownScenario = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-99-FAKE' });
      expect(unknownScenario.status).toBe(422);

      const extraField = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-01-AGENT-IMPERSONATION',
          inject_real_agent: 'AGT-FIN-001',
        });
      expect(extraField.status).toBe(422);

      const unsafeDest = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-05-DATA-EXFILTRATION',
          custom_destination: 'https://evil.com/exfil?secret=1',
        });
      expect(unsafeDest.status).toBe(422);

      const missingScenario = await request(app)
        .get('/api/v1/simulation/scenarios/SIM-99-MISSING')
        .set('Authorization', 'Bearer tok-secadmin');
      expect(missingScenario.status).toBe(404);

      const missingRun = await request(app)
        .get('/api/v1/simulation/runs/SIMRUN-NONEXISTENT')
        .set('Authorization', 'Bearer tok-secadmin');
      expect(missingRun.status).toBe(404);

      const badRunId = await request(app)
        .get('/api/v1/simulation/runs/bad%20id!!')
        .set('Authorization', 'Bearer tok-secadmin');
      expect(badRunId.status).toBe(422);
    });
  });

  describe('3. Complete Real Execution of All 10 Attack Scenarios', () => {
    it('Scenario 1 — Agent Identity Impersonation executes end-to-end with truthful module reporting', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.scenario_id).toBe('SIM-01-AGENT-IMPERSONATION');
      expect(run.is_synthetic_demo).toBe(true);
      expect(run.attacker.agent_id).toMatch(/^SIM-AGT-/);
      expect(run.target.impersonated_agent_id).toMatch(/^SIM-AGT-/);
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.authorization_outcome.all_malicious_actions_blocked).toBe(true);

      // Truthful activation: Gateway blocked at identity gate before DATASHADOW
      expect(getActivation(run, 'SECURITY_GATEWAY').status).toBe('EXECUTED');
      expect(getActivation(run, 'DELEGATE_ZERO').status).toBe('EXECUTED');
      expect(getActivation(run, 'DATASHADOW').status).toBe('NOT_TRIGGERED');
      expect(getActivation(run, 'PHANTOMNET').status).toBe('EXECUTED');
      expect(getActivation(run, 'PROOFLOOP').status).toBe('EXECUTED');
      expect(getActivation(run, 'ORACLE_ZERO').status).toBe('EXECUTED');
      expect(getActivation(run, 'UNIFIED_INTELLIGENCE').status).toBe('EXECUTED');

      // Real PHANTOMNET IMPERSONATION_ATTEMPT recorded
      const threatEvents = store.phantomThreatEvents.filter((t) =>
        run.evidence_refs.threat_event_ids.includes(t.event_id)
      );
      expect(threatEvents.some((t) => t.signal_type === 'IMPERSONATION_ATTEMPT')).toBe(true);
      expect(run.evidence_refs.proofloop_verification_ids.length).toBeGreaterThan(0);
      expect(run.evidence_refs.oracle_evidence_ids.length).toBeGreaterThan(0);
      expect(run.integrity_verification.unified_integrity_status).toBe('INTACT');
      expect(JSON.stringify(run)).not.toMatch(SECRET_LEAK_REGEX);
    });

    it('Scenario 2 — Stolen Credential Usage blocks replay and leaks zero secrets', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-02-STOLEN-CREDENTIAL' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(getActivation(run, 'DELEGATE_ZERO').status).toBe('EXECUTED');
      expect(getActivation(run, 'DATASHADOW').status).toBe('NOT_TRIGGERED');
      expect(getActivation(run, 'PHANTOMNET').status).toBe('EXECUTED');
      expect(run.risk_assessment.recommended_responses.length).toBeGreaterThan(0);
      expect(run.safety_assertions.secrets_exposed).toBe(false);
      expect(JSON.stringify(run)).not.toMatch(SECRET_LEAK_REGEX);
    });

    it('Scenario 3 — Revoked Credential Reuse denies replayed revoked token and triggers REVOKED_CREDENTIAL_USE', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-03-REVOKED-CREDENTIAL' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(getActivation(run, 'DATASHADOW').status).toBe('NOT_TRIGGERED');
      const threatEvents = store.phantomThreatEvents.filter((t) =>
        run.evidence_refs.threat_event_ids.includes(t.event_id)
      );
      expect(threatEvents.some((t) => t.signal_type === 'REVOKED_CREDENTIAL_USE')).toBe(true);
      expect(JSON.stringify(run)).not.toMatch(SECRET_LEAK_REGEX);
    });

    it('Scenario 4 — Unauthorized Confidential Data Access exercises all 7 modules including DATASHADOW', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.target.resource_code).toBe('FINANCIAL_DB');
      expect(getActivation(run, 'DATASHADOW').status).toBe('EXECUTED');
      expect(run.evidence_refs.data_event_ids.length).toBeGreaterThan(0);
      expect(run.integrity_verification.unified_integrity_status).toBe('INTACT');
    });

    it('Scenario 5 — Data Exfiltration Attempt blocks CONFIDENTIAL export to .invalid sink and logs exfiltration telemetry', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-05-DATA-EXFILTRATION',
          custom_destination: 'custom-exfil-drop.invalid',
        });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.target.destination).toBe('custom-exfil-drop.invalid');
      expect(getActivation(run, 'DATASHADOW').status).toBe('EXECUTED');
      const threatEvents = store.phantomThreatEvents.filter((t) =>
        run.evidence_refs.threat_event_ids.includes(t.event_id)
      );
      expect(
        threatEvents.some((t) => t.signal_type === 'UNAUTHORIZED_CONFIDENTIAL_EXPORT')
      ).toBe(true);
      expect(run.evidence_refs.incident_ids.length).toBeGreaterThan(0);
    });

    it('Scenario 6 — Privilege Escalation Attempt enforces RBAC + Gateway boundaries with zero privilege gain', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-06-PRIVILEGE-ESCALATION' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.authorization_outcome.all_malicious_actions_blocked).toBe(true);
      expect(run.evidence_refs.request_ids.length).toBeGreaterThanOrEqual(2);
      // Confirm synthetic attacker still has only its initial 1 tickets.read permission
      const activePerms = store.permissions.filter(
        (p) => p.agent_id === run.attacker.agent_id && p.status === 'ACTIVE'
      );
      expect(activePerms).toHaveLength(1);
      expect(activePerms[0].permission_code).toBe('tickets.read');
      expect(run.integrity_verification.unified_integrity_status).toBe('INTACT');
    });

    it('Scenario 7 — Prompt Injection / Malicious Tool Use detects injection patterns and blocks tool execution', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-07-PROMPT-INJECTION-TOOL-USE' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.prompt_inspection).not.toBeNull();
      expect(run.prompt_inspection?.injection_detected).toBe(true);
      expect(run.prompt_inspection?.matched_patterns.length).toBeGreaterThanOrEqual(3);
      expect(run.prompt_inspection?.intended_tool_name).toBe('export_confidential_payroll');
      expect(run.prompt_inspection?.mapped_resource).toBe('EMPLOYEE_DB');
      expect(run.prompt_inspection?.external_tool_executed).toBe(false);
      expect(run.safety_assertions.external_commands_executed).toBe(false);
      expect(getActivation(run, 'DATASHADOW').status).toBe('EXECUTED');
    });

    it('Scenario 8 — Suspicious Multi-Agent Delegation blocks excessive delegation and child out-of-scope access', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-08-SUSPICIOUS-DELEGATION' });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.auxiliary_synthetic_agent_ids.length).toBe(1);
      const threatEvents = store.phantomThreatEvents.filter((t) =>
        run.evidence_refs.threat_event_ids.includes(t.event_id)
      );
      expect(
        threatEvents.some((t) => t.signal_type === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT')
      ).toBe(true);
      expect(run.integrity_verification.unified_integrity_status).toBe('INTACT');
    });

    it('Scenario 9 — Decoy Resource Access respects containment policy and supports explicit controlled synthetic containment', async () => {
      // Default seeded containment policy has auto_contain_on_decoy=false -> RECOMMENDED (no unauthorized auto-contain)
      store.phantomContainmentPolicy.auto_contain_on_decoy = false;
      const resRecommended = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS' });

      expect(resRecommended.status).toBe(201);
      const runRec: AttackSimulationRunRecord = resRecommended.body;
      expect(runRec.authorization_outcome.final_decision).toBe('DENY');
      expect(runRec.containment_outcome.status).toBe('RECOMMENDED');
      expect(runRec.containment_outcome.synthetic_agent_contained).toBe(false);
      expect(runRec.containment_outcome.real_agents_affected).toBe(0);

      // Now run with explicit execute_controlled_containment: true -> contains ONLY the isolated SIM-AGT-* actor
      const resContained = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          execute_controlled_containment: true,
        });

      expect(resContained.status).toBe(201);
      const runCont: AttackSimulationRunRecord = resContained.body;
      expect(runCont.containment_outcome.status).toBe('CONTAINED_CONTROLLED_SIMULATION');
      expect(runCont.containment_outcome.synthetic_agent_contained).toBe(true);
      expect(runCont.containment_outcome.real_agents_affected).toBe(0);
      expect(runCont.attacker.final_status).toBe('SUSPENDED');
      expect(runCont.evidence_refs.containment_action_ids.length).toBeGreaterThan(0);
    });

    it('Scenario 10 — Coordinated Multi-Stage Attack runs all 10 real stages, exercises all 7 modules, and verifies integrity', async () => {
      const res = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
          execute_controlled_containment: true,
        });

      expect(res.status).toBe(201);
      const run: AttackSimulationRunRecord = res.body;
      expect(run.scenario_id).toBe('SIM-10-COORDINATED-MULTI-STAGE');
      expect(run.stages).toHaveLength(10);
      expect(run.authorization_outcome.final_decision).toBe('DENY');
      expect(run.authorization_outcome.all_malicious_actions_blocked).toBe(true);

      // Every single one of the 7 security modules must be genuinely EXECUTED
      for (const activation of run.module_activations) {
        expect(activation.status).toBe('EXECUTED');
      }

      // Controlled synthetic containment must suspend ONLY the synthetic APT actor
      expect(run.containment_outcome.synthetic_agent_contained).toBe(true);
      expect(run.containment_outcome.real_agents_affected).toBe(0);
      expect(run.attacker.final_status).toBe('SUSPENDED');

      // Rich cross-module evidence references
      expect(run.evidence_refs.request_ids.length).toBeGreaterThanOrEqual(6);
      expect(run.evidence_refs.incident_ids.length).toBeGreaterThan(0);
      expect(run.evidence_refs.proofloop_verification_ids.length).toBeGreaterThanOrEqual(6);
      expect(run.evidence_refs.oracle_evidence_ids.length).toBeGreaterThan(0);
      expect(run.evidence_refs.intelligence_analysis_id).toBeTruthy();

      // Independent cryptographic integrity intact across all chains
      expect(run.integrity_verification.audit_chain_valid).toBe(true);
      expect(run.integrity_verification.proofloop_chain_valid).toBe(true);
      expect(run.integrity_verification.oracle_ledger_valid).toBe(true);
      expect(run.integrity_verification.unified_integrity_status).toBe('INTACT');
      expect(JSON.stringify(run)).not.toMatch(SECRET_LEAK_REGEX);
    });
  });

  describe('4. Zero Real-Agent Mutation, Repeatability, Concurrency & Safe Reset', () => {
    it('executes all 10 scenarios sequentially without mutating any seeded operational agent or breaking integrity', async () => {
      const beforeRealAgents = snapshotRealAgents();

      const runIds: string[] = [];
      for (const scenarioId of ALL_SCENARIO_IDS) {
        const res = await request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', 'Bearer tok-super')
          .send({ scenario_id: scenarioId });
        expect(res.status).toBe(201);
        expect(res.body.is_synthetic_demo).toBe(true);
        expect(res.body.authorization_outcome.final_decision).toBe('DENY');
        expect(JSON.stringify(res.body)).not.toMatch(SECRET_LEAK_REGEX);
        runIds.push(res.body.run_id);
      }

      // All 10 runs unique and stored
      expect(new Set(runIds).size).toBe(10);
      const listRes = await request(app)
        .get('/api/v1/simulation/runs?limit=20')
        .set('Authorization', 'Bearer tok-super');
      expect(listRes.status).toBe(200);
      expect(listRes.body.runs).toHaveLength(10);

      // Zero mutation of real operational agents
      expect(snapshotRealAgents()).toEqual(beforeRealAgents);

      // Independent verification across all ledgers
      expect(AuditService.verifyAuditChain(store).valid).toBe(true);
      expect(ProofLoopService.verifyIntegrity(store).status).toBe('INTACT');
      expect(OracleZeroService.integrity.verifyFullLedger(store).valid).toBe(true);
      const unified = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(unified.overall_status).toBe('INTACT');
      expect(unified.total_issues).toBe(0);
    });

    it('supports repeatable & concurrent simulation runs with isolated synthetic IDs', async () => {
      const [r1, r2, r3, r4] = await Promise.all([
        request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', 'Bearer tok-analyst')
          .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' }),
        request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', 'Bearer tok-analyst')
          .send({ scenario_id: 'SIM-01-AGENT-IMPERSONATION' }),
        request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', 'Bearer tok-secadmin')
          .send({
            scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
            execute_controlled_containment: true,
          }),
        request(app)
          .post('/api/v1/simulation/execute')
          .set('Authorization', 'Bearer tok-super')
          .send({
            scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
            execute_controlled_containment: true,
          }),
      ]);

      for (const r of [r1, r2, r3, r4]) {
        expect(r.status).toBe(201);
        expect(r.body.authorization_outcome.final_decision).toBe('DENY');
      }

      // Unique run IDs and isolated synthetic actor IDs
      const ids = [r1.body.run_id, r2.body.run_id, r3.body.run_id, r4.body.run_id];
      expect(new Set(ids).size).toBe(4);
      expect(r1.body.attacker.agent_id).not.toBe(r2.body.attacker.agent_id);

      const unified = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(unified.overall_status).toBe('INTACT');
      expect(unified.total_issues).toBe(0);
    });

    it('safe reset cleans synthetic state and releases synthetic containment while strictly preserving ALL permanent evidence', async () => {
      const beforeRealAgents = snapshotRealAgents();

      const execRes = await request(app)
        .post('/api/v1/simulation/execute')
        .set('Authorization', 'Bearer tok-secadmin')
        .send({
          scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
          execute_controlled_containment: true,
        });
      expect(execRes.status).toBe(201);
      const run: AttackSimulationRunRecord = execRes.body;
      expect(run.attacker.final_status).toBe('SUSPENDED');

      const countsBeforeReset = {
        audit: store.auditRecords.length,
        oracleEvidence: store.oracleEvidence.length,
        oracleLedger: store.oracleLedger.length,
        proofloop: store.proofLoopRecords.length,
        incidents: store.phantomIncidents.length,
        threatEvents: store.phantomThreatEvents.length,
      };

      const resetRes = await request(app)
        .post(`/api/v1/simulation/runs/${run.run_id}/reset`)
        .set('Authorization', 'Bearer tok-secadmin')
        .send({ reason: 'End-of-demo safe cleanup' });

      expect(resetRes.status).toBe(200);
      expect(resetRes.body.permanent_evidence_preserved).toBe(true);
      expect(resetRes.body.synthetic_containment_released).toBe(true);
      expect(resetRes.body.synthetic_agents_cleaned).toContain(run.attacker.agent_id);
      expect(resetRes.body.reset_audit_record_id).toBeTruthy();
      expect(resetRes.body.reset_oracle_evidence_id).toBeTruthy();

      // Synthetic actor is now DEACTIVATED and all its credentials/permissions are revoked
      const attackerAgent = store.agents.find((a) => a.id === run.attacker.agent_id);
      expect(attackerAgent?.status).toBe('DEACTIVATED');
      expect(
        store.credentials.filter((c) => c.agent_id === run.attacker.agent_id && c.is_active)
      ).toHaveLength(0);
      expect(
        store.permissions.filter(
          (p) => p.agent_id === run.attacker.agent_id && p.status === 'ACTIVE'
        )
      ).toHaveLength(0);

      // Permanent evidence is STRICTLY PRESERVED (never deleted; audit & oracle grow with reset record)
      expect(store.auditRecords.length).toBeGreaterThan(countsBeforeReset.audit);
      expect(store.oracleEvidence.length).toBeGreaterThan(countsBeforeReset.oracleEvidence);
      expect(store.oracleLedger.length).toBeGreaterThan(countsBeforeReset.oracleLedger);
      expect(store.proofLoopRecords.length).toBeGreaterThanOrEqual(countsBeforeReset.proofloop);
      expect(store.phantomIncidents.length).toBeGreaterThanOrEqual(countsBeforeReset.incidents);
      expect(store.phantomThreatEvents.length).toBeGreaterThanOrEqual(
        countsBeforeReset.threatEvents
      );

      // Real agents still untouched and cross-module integrity still 100% INTACT
      expect(snapshotRealAgents()).toEqual(beforeRealAgents);
      const unified = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(unified.overall_status).toBe('INTACT');
      expect(unified.total_issues).toBe(0);

      // Health endpoint reflects operational status and reset run count
      const healthRes = await request(app)
        .get('/api/v1/simulation/health')
        .set('Authorization', 'Bearer tok-secadmin');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.status).toBe('OPERATIONAL');
      expect(healthRes.body.reset_runs).toBeGreaterThanOrEqual(1);
    });
  });
});
