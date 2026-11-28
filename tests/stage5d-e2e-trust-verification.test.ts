import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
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
  'tok-viewer-5d': {
    uid: 'uid-viewer-5d',
    email: 'viewer5d@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Viewer Operator',
  },
  'tok-auditor-5d': {
    uid: 'uid-auditor-5d',
    email: 'auditor5d@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Auditor Operator',
  },
  'tok-analyst-5d': {
    uid: 'uid-analyst-5d',
    email: 'analyst5d@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-secadmin-5d': {
    uid: 'uid-secadmin-5d',
    email: 'secadmin5d@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin',
  },
  'tok-superadmin-5d': {
    uid: 'uid-superadmin-5d',
    email: 'superadmin5d@trustfabric.local',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin',
  },
};

describe('Stage 5D — End-to-End Trust Verification & Security Lifecycle Orchestration', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (token: string) => {
      const match = TOKENS[token];
      if (!match) {
        throw new Error('Invalid test token');
      }
      return match;
    });
    const created = createSecurityApiApp({ seed: true });
    store = created.store;
    app = created.app;
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    clearOperatorRoleOverridesForTests();
  });

  // 1. Successful full lifecycle (TRUST_VERIFIED)
  it('1. executes the complete 8-stage security lifecycle and produces TRUST_VERIFIED when multi-layer containment, independent verification, ProofLoop, Oracle Zero, and Report succeed', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.transaction_id).toMatch(/^TXN-E2E-/);
    expect(tx.status).toBe('COMPLETED');
    expect(tx.stage_order).toEqual([
      'ATTACK',
      'DETECT',
      'ANALYZE',
      'DECIDE',
      'RESPOND',
      'VERIFY',
      'RECORD',
      'REPORT',
    ]);
    for (const sName of tx.stage_order) {
      expect(tx.stages[sName].status).toBe('COMPLETED');
    }
    expect(tx.verification.overall_verified).toBe(true);
    expect(tx.verification.proofloop_chain_intact).toBe(true);
    expect(tx.evidence_completeness.complete).toBe(true);
    expect(tx.verdict.outcome).toBe('TRUST_VERIFIED');
    expect(tx.report_generated).toBe(true);
    expect(tx.oracle_recording.recorded).toBe(true);

    // Verify all retrieval endpoints with read-only AUDITOR role (e2e:read / e2e:report)
    const getRun = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getRun.status).toBe(200);

    const getTimeline = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/timeline`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getTimeline.status).toBe(200);
    expect(getTimeline.body.timeline.length).toBeGreaterThanOrEqual(8);

    const getEvidence = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/evidence`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getEvidence.status).toBe(200);
    expect(getEvidence.body.complete).toBe(true);

    const getVerification = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/verification`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getVerification.status).toBe(200);
    expect(getVerification.body.overall_verified).toBe(true);

    const getVerdict = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/verdict`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getVerdict.status).toBe(200);
    expect(getVerdict.body.outcome).toBe('TRUST_VERIFIED');

    const getReportJson = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/report`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getReportJson.status).toBe(200);

    const getReportHtml = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/report?format=html`)
      .set('Authorization', 'Bearer tok-auditor-5d');
    expect(getReportHtml.status).toBe(200);
    expect(getReportHtml.text).toContain('TRUSTFABRIC NEXUS');
    expect(getReportHtml.text).toContain(tx.transaction_id);
  });

  // 2. Attack blocked at gateway (ATTACK_BLOCKED_AND_VERIFIED)
  it('2. produces ATTACK_BLOCKED_AND_VERIFIED when an attack is blocked immediately at the Security Gateway without post-compromise containment', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-analyst-5d')
      .send({
        scenario_id: 'SIM-03-REVOKED-CREDENTIAL',
        response_mode: 'MONITOR',
        execute_containment: false,
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verdict.outcome).toBe('ATTACK_BLOCKED_AND_VERIFIED');
    expect(tx.detection.attack_blocked_at_gateway).toBe(true);
    expect(tx.verification.overall_verified).toBe(true);
  });

  // 3. Threat detected but response pending (ATTACK_DETECTED_RESPONSE_PENDING)
  it('3. produces ATTACK_DETECTED_RESPONSE_PENDING when response mode is APPROVAL_REQUIRED without a secondary approver', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-05-DATA-EXFILTRATION',
        response_mode: 'APPROVAL_REQUIRED',
        execute_containment: true,
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_PENDING');
    expect(tx.status).toBe('AWAITING_APPROVAL');
    expect(tx.decision.plan_status).toBe('PENDING_APPROVAL');
  });

  // 4. Successful containment and independent verification (ATTACK_CONTAINED_AND_VERIFIED)
  it('4. independently verifies containment state across agent, credentials, delegations, destinations, and ProofLoop chain (ATTACK_CONTAINED_AND_VERIFIED)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verification.overall_verified).toBe(true);
    expect(tx.verification.proofloop_records_verified).toBe(true);
    expect(tx.verification.proofloop_chain_intact).toBe(true);
    expect(tx.verdict.outcome).toBe('ATTACK_CONTAINED_AND_VERIFIED');

    const syntheticAgent = store.agents.find((a) => a.id === tx.target_synthetic_agent_id);
    expect(syntheticAgent).toBeDefined();
    expect(['SUSPENDED', 'DEACTIVATED', 'INACTIVE']).toContain(syntheticAgent?.status);
  });

  // 5. Response reports success but target state is unchanged (STATE_UNCHANGED_DESPITE_SUCCESS)
  it('5. detects when response reports success but target agent state remains active (STATE_UNCHANGED_DESPITE_SUCCESS -> VERIFICATION_FAILED)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'STATE_UNCHANGED_DESPITE_SUCCESS',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verification.overall_verified).toBe(false);
    expect(tx.verification.claimed_success_but_state_unchanged).toBe(true);
    expect(tx.verdict.outcome).toBe('VERIFICATION_FAILED');
  });

  // 6. Partial containment (PARTIAL_CONTAINMENT)
  it('6. detects partial containment when a planned containment action fails (PARTIAL_CONTAINMENT -> VERIFICATION_FAILED)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'PARTIAL_CONTAINMENT',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verification.overall_verified).toBe(false);
    expect(tx.verification.partial_containment_detected).toBe(true);
    expect(tx.verdict.outcome).toBe('VERIFICATION_FAILED');
  });

  // 7. Missing PROOFLOOP evidence (MISSING_PROOFLOOP_EVIDENCE)
  it('7. fails verification and evidence completeness when PROOFLOOP records are missing (MISSING_PROOFLOOP_EVIDENCE -> EVIDENCE_INCOMPLETE)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'MISSING_PROOFLOOP_EVIDENCE',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verification.missing_proofloop_detected).toBe(true);
    expect(['EVIDENCE_INCOMPLETE', 'VERIFICATION_FAILED']).toContain(tx.verdict.outcome);
  });

  // 8. Unrelated PROOFLOOP record (UNRELATED_PROOFLOOP_RECORD)
  it('8. detects unrelated cross-transaction PROOFLOOP records attached to a transaction (UNRELATED_PROOFLOOP_RECORD -> VERIFICATION_FAILED)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'UNRELATED_PROOFLOOP_RECORD',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.verification.unrelated_proofloop_detected).toBe(true);
    expect(tx.verification.overall_verified).toBe(false);
    expect(tx.verdict.outcome).toBe('VERIFICATION_FAILED');
  });

  // 9. Invalid transaction correlation (INVALID_TRANSACTION_CORRELATION)
  it('9. detects mismatched transaction_id correlation in causal evidence graph (INVALID_TRANSACTION_CORRELATION -> EVIDENCE_INCOMPLETE)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'INVALID_TRANSACTION_CORRELATION',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.evidence_completeness.complete).toBe(false);
    expect(
      tx.evidence_completeness.anomalies.some(
        (a: { anomaly_type: string }) =>
          a.anomaly_type === 'INCORRECT_TRANSACTION_ID' ||
          a.anomaly_type === 'CROSS_TRANSACTION_EVIDENCE'
      )
    ).toBe(true);
    expect(tx.verdict.outcome).toBe('EVIDENCE_INCOMPLETE');
  });

  // 10. Duplicate evidence (DUPLICATE_EVIDENCE)
  it('10. detects duplicate evidence nodes in causal evidence graph (DUPLICATE_EVIDENCE -> EVIDENCE_INCOMPLETE)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'DUPLICATE_EVIDENCE',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.evidence_completeness.complete).toBe(false);
    expect(
      tx.evidence_completeness.anomalies.some(
        (a: { anomaly_type: string }) => a.anomaly_type === 'DUPLICATE_EVIDENCE'
      )
    ).toBe(true);
    expect(tx.verdict.outcome).toBe('EVIDENCE_INCOMPLETE');
  });

  // 11. Missing evidence (MISSING_EVIDENCE)
  it('11. detects missing required evidence categories and broken causal links (MISSING_EVIDENCE -> EVIDENCE_INCOMPLETE)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'MISSING_EVIDENCE',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.evidence_completeness.complete).toBe(false);
    expect(
      tx.evidence_completeness.anomalies.some(
        (a: { anomaly_type: string }) =>
          a.anomaly_type === 'MISSING_EVIDENCE' || a.anomaly_type === 'BROKEN_CAUSAL_LINK'
      )
    ).toBe(true);
    expect(tx.verdict.outcome).toBe('EVIDENCE_INCOMPLETE');
  });

  // 12. ORACLE ZERO failure (ORACLE_ZERO_RECORDING_FAILURE)
  it('12. handles ORACLE ZERO recording failure honestly without fabricating an audit record (ORACLE_ZERO_RECORDING_FAILURE -> EVIDENCE_INCOMPLETE)', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'ORACLE_ZERO_RECORDING_FAILURE',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.stages.RECORD.status).toBe('FAILED');
    expect(tx.oracle_recording.recorded).toBe(false);
    expect(tx.verdict.outcome).toBe('EVIDENCE_INCOMPLETE');
  });

  // 13. Report generation failure (REPORT_GENERATION_FAILURE)
  it('13. handles report generation failure and returns HTTP 409 when requesting /report on a failed report stage', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'REPORT_GENERATION_FAILURE',
        },
      });

    expect(res.status).toBe(201);
    const tx = res.body;
    expect(tx.stages.REPORT.status).toBe('FAILED');
    expect(tx.report_generated).toBe(false);
    expect(tx.verdict.outcome).toBe('LIFECYCLE_INCOMPLETE');

    const getReport = await request(app)
      .get(`/api/v1/e2e/runs/${tx.transaction_id}/report`)
      .set('Authorization', 'Bearer tok-secadmin-5d');
    expect(getReport.status).toBe(409);
    expect(getReport.body.code).toBe('REPORT_GENERATION_FAILED');
  });

  // 14. Unauthorized execution (RBAC enforcement)
  it('14. enforces RBAC permissions for starting runs, overriding response mode, executing containment, and injecting faults', async () => {
    // VIEWER cannot start an E2E run (lacks e2e:run)
    const viewerStart = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-viewer-5d')
      .send({
        scenario_id: 'SIM-03-REVOKED-CREDENTIAL',
      });
    expect(viewerStart.status).toBe(403);

    // AUDITOR cannot start an E2E run (lacks e2e:run)
    const auditorStart = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-auditor-5d')
      .send({
        scenario_id: 'SIM-03-REVOKED-CREDENTIAL',
      });
    expect(auditorStart.status).toBe(403);

    // SECURITY_ANALYST can run E2E in MONITOR mode, but CANNOT inject faults (lacks e2e:fault_inject)
    const analystFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-analyst-5d')
      .send({
        scenario_id: 'SIM-03-REVOKED-CREDENTIAL',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'ATTACK_STAGE_FAILURE',
        },
      });
    expect(analystFault.status).toBe(403);
    expect(analystFault.body.code).toBe('FAULT_INJECTION_PERMISSION_DENIED');

    // SECURITY_ANALYST cannot override response_mode (lacks response:configure)
    const analystModeOverride = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-analyst-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
      });
    expect(analystModeOverride.status).toBe(403);
    expect(analystModeOverride.body.code).toBe('E2E_MODE_OVERRIDE_FORBIDDEN');
  });

  // 15. Self-approval attempt & synthetic approver attempt
  it('15. blocks self-approval and synthetic approver identities during APPROVAL_REQUIRED containment', async () => {
    // Self-approval attempt (approver_actor_key matches initiating operator key) -> 403 SELF_APPROVAL_FORBIDDEN
    const selfApprove = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'APPROVAL_REQUIRED',
        execute_containment: true,
        approver_actor_label: 'secadmin5d@trustfabric.local',
        approver_actor_key: 'uid:uid-secadmin-5d',
      });
    expect(selfApprove.status).toBe(403);
    expect(selfApprove.body.code).toBe('SELF_APPROVAL_FORBIDDEN');

    // Synthetic approver identity attempt (SIM-AGT-*) -> 403 SYNTHETIC_APPROVER_FORBIDDEN
    const synthApprove = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'APPROVAL_REQUIRED',
        execute_containment: true,
        approver_actor_label: 'SIM-AGT-FAKE-APPROVER',
        approver_actor_key: 'actor:sim-agt-fake-approver',
      });
    expect(synthApprove.status).toBe(403);
    expect(synthApprove.body.code).toBe('SYNTHETIC_APPROVER_FORBIDDEN');
  });

  // 16. Cross-run response-mode isolation
  it('16. preserves global store.responseMode across E2E runs configured with per-run response_mode overrides', async () => {
    expect(store.responseMode).toBe('MONITOR');

    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
      });

    expect(res.status).toBe(201);
    expect(res.body.response_mode_used).toBe('POLICY_AUTHORIZED_AUTOMATION');
    expect(store.responseMode).toBe('MONITOR');
  });

  // 17. Fault injection isolation & all stage fault modes
  it('17. enforces explicit fault injection authorization and isolates all stage fault modes without corrupting historical records', async () => {
    // Rejects fault_injection when authorize_fault_injection is false
    const unauthFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: false,
          mode: 'ATTACK_STAGE_FAILURE',
        },
      });
    expect(unauthFault.status).toBe(403);
    expect(unauthFault.body.code).toBe('FAULT_INJECTION_AUTHORIZATION_REQUIRED');

    const auditCountBefore = store.auditRecords.length;

    // Test ATTACK_STAGE_FAILURE -> DEMONSTRATION_FAILED
    const attackFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'ATTACK_STAGE_FAILURE',
        },
      });
    expect(attackFault.status).toBe(201);
    expect(attackFault.body.verdict.outcome).toBe('DEMONSTRATION_FAILED');

    // Test DETECT_STAGE_FAILURE -> DEMONSTRATION_FAILED
    const detectFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'DETECT_STAGE_FAILURE',
        },
      });
    expect(detectFault.status).toBe(201);
    expect(detectFault.body.verdict.outcome).toBe('DEMONSTRATION_FAILED');

    // Test ANALYZE_STAGE_TIMEOUT -> LIFECYCLE_INCOMPLETE
    const analyzeFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'ANALYZE_STAGE_TIMEOUT',
        },
      });
    expect(analyzeFault.status).toBe(201);
    expect(analyzeFault.body.verdict.outcome).toBe('LIFECYCLE_INCOMPLETE');

    // Test DECIDE_STAGE_DENIAL -> ATTACK_DETECTED_RESPONSE_FAILED
    const decideFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'DECIDE_STAGE_DENIAL',
        },
      });
    expect(decideFault.status).toBe(201);
    expect(decideFault.body.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_FAILED');

    // Test RESPOND_STAGE_FAILURE -> ATTACK_DETECTED_RESPONSE_FAILED
    const respondFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'RESPOND_STAGE_FAILURE',
        },
      });
    expect(respondFault.status).toBe(201);
    expect(respondFault.body.verdict.outcome).toBe('ATTACK_DETECTED_RESPONSE_FAILED');

    // Test VERIFY_STAGE_FAILURE & PROOFLOOP_INTEGRITY_FAILURE -> VERIFICATION_FAILED
    const verifyFault = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'PROOFLOOP_INTEGRITY_FAILURE',
        },
      });
    expect(verifyFault.status).toBe(201);
    expect(verifyFault.body.verdict.outcome).toBe('VERIFICATION_FAILED');

    // Historical audit records remain intact and append-only
    expect(store.auditRecords.length).toBeGreaterThanOrEqual(auditCountBefore);
  });

  // 18. Safe cancellation and retry
  it('18. supports safe cancellation preserving forensic history and explicit operator retry with attempt tracking', async () => {
    const initialRun = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
        response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
        execute_containment: true,
        fault_injection: {
          enabled: true,
          authorize_fault_injection: true,
          mode: 'RESPOND_STAGE_FAILURE',
        },
      });
    expect(initialRun.status).toBe(201);
    const txId = initialRun.body.transaction_id;

    // Cancel transaction
    const cancelled = await request(app)
      .post(`/api/v1/e2e/runs/${txId}/cancel`)
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({ reason: 'Operator cancelled transaction after simulated respond fault' });
    expect(cancelled.status).toBe(200);
    expect(cancelled.body.status).toBe('CANCELLED');
    expect(cancelled.body.verdict.outcome).toBe('LIFECYCLE_INCOMPLETE');

    // Retry requires explicit confirm_retry: true
    const unconfirmedRetry = await request(app)
      .post(`/api/v1/e2e/runs/${txId}/retry`)
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({ confirm_retry: false, reason: 'Unconfirmed retry attempt' });
    expect(unconfirmedRetry.status).toBe(422);

    // Explicit retry with clear_fault_injection: true succeeds and links to original transaction
    const retried = await request(app)
      .post(`/api/v1/e2e/runs/${txId}/retry`)
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        confirm_retry: true,
        clear_fault_injection: true,
        reason: 'Clean retry without fault injection',
      });
    expect(retried.status).toBe(201);
    expect(retried.body.transaction_id).not.toBe(txId);
    expect(retried.body.retry_of_transaction_id).toBe(txId);
    expect(retried.body.attempt_number).toBe(2);
    expect(retried.body.fault_injection.enabled).toBe(false);
    expect(retried.body.verdict.outcome).toBe('TRUST_VERIFIED');
  });

  // 19. Verdict correctness across dual-control approval workflow
  it('19. produces TRUST_VERIFIED when APPROVAL_REQUIRED containment is approved by a distinct human operator identity', async () => {
    const res = await request(app)
      .post('/api/v1/e2e/runs')
      .set('Authorization', 'Bearer tok-secadmin-5d')
      .send({
        scenario_id: 'SIM-01-AGENT-IMPERSONATION',
        response_mode: 'APPROVAL_REQUIRED',
        execute_containment: true,
        approver_actor_label: 'superadmin5d@trustfabric.local',
        approver_actor_key: 'uid:uid-superadmin-5d',
      });

    expect(res.status).toBe(201);
    expect(res.body.response.dual_control_satisfied).toBe(true);
    expect(res.body.verification.overall_verified).toBe(true);
    expect(res.body.verdict.outcome).toBe('TRUST_VERIFIED');
  });
});
