import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  getConfig,
  getSecurityConfigIssues,
  isBootstrapAdminIdentity,
} from '../server/config.ts';
import {
  clearOperatorRoleOverridesForTests,
  clearRevokedSessionsForTests,
  resolveEnterpriseOperatorRole,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
  type VerifiedFirebaseClaims,
} from '../server/security/auth.ts';
import { AuditService } from '../server/services/auditService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import { EnforcementVerificationEngine } from '../server/services/aiRiskIntelligence/enforcementVerificationEngine.ts';
import { UnifiedAgentRiskEngine } from '../server/services/aiRiskIntelligence/unifiedAgentRiskEngine.ts';
import {
  __setTestOnlyIncompleteStateMutationForTests,
  UnifiedEnforcementEngine,
} from '../server/services/aiRiskIntelligence/unifiedEnforcementEngine.ts';
import type { EnterpriseRole } from '../server/security/rbac.ts';
import type { TrustFabricStore } from '../server/store.ts';

const ROOT_DIR = path.resolve(process.cwd());

const TEST_TOKENS: Record<
  string,
  {
    uid: string;
    email: string;
    role: EnterpriseRole;
    emailVerified?: boolean;
  }
> = {
  'tok-super-1': {
    uid: 'uid-super-1',
    email: 'super1@trustfabric.test',
    role: 'SUPER_ADMIN',
  },
  'tok-admin-1': {
    uid: 'uid-admin-1',
    email: 'admin1@trustfabric.test',
    role: 'SECURITY_ADMIN',
  },
  'tok-admin-2': {
    uid: 'uid-admin-2',
    email: 'admin2@trustfabric.test',
    role: 'SECURITY_ADMIN',
  },
  'tok-analyst-1': {
    uid: 'uid-analyst-1',
    email: 'analyst1@trustfabric.test',
    role: 'SECURITY_ANALYST',
  },
  'tok-auditor-1': {
    uid: 'uid-auditor-1',
    email: 'auditor1@trustfabric.test',
    role: 'AUDITOR',
  },
  'tok-viewer-1': {
    uid: 'uid-viewer-1',
    email: 'viewer1@trustfabric.test',
    role: 'VIEWER',
  },
  'tok-synth-admin': {
    uid: 'SYNTH-UID-999',
    email: 'synthetic-approver@trustfabric.test',
    role: 'SECURITY_ADMIN',
  },
};

function installTestOperators() {
  setFirebaseTokenVerifierForTests(async (idToken: string): Promise<VerifiedFirebaseClaims> => {
    const rec = TEST_TOKENS[idToken];
    if (!rec) {
      throw new Error('Invalid test token');
    }
    return {
      uid: rec.uid,
      email: rec.email,
      email_verified: rec.emailVerified ?? true,
      name: rec.email.split('@')[0],
    };
  });

  setUserRoleLookupForTests(async (uid: string) => {
    const matched = Object.values(TEST_TOKENS).find((t) => t.uid === uid);
    return matched ? matched.role : null;
  });
}

function elevateAgentToCriticalRisk(store: TrustFabricStore, agentId: string): string {
  const ag = store.agents.find((a) => a.id === agentId);
  if (!ag) throw new Error(`Agent ${agentId} not found`);
  ag.trust_score = 10;
  ag.status = 'ACTIVE';

  const now = new Date().toISOString();
  // Seed multi-module severe signals so deterministic risk reaches HIGH/CRITICAL (>= 60)
  for (let i = 0; i < 5; i++) {
    store.phantomThreatEvents.push({
      event_id: `THR-7F1-${i}`,
      request_id: `REQ-7F1-${i}`,
      created_at: now,
      signal_type: i === 0 ? 'DECOY_RESOURCE_ACCESS' : 'UNAUTHORIZED_CONFIDENTIAL_EXPORT',
      raw_severity: 'CRITICAL',
      agent_id: agentId,
      resource_code: 'FINANCIAL_DB',
      description: 'Critical exfiltration / decoy signal for deterministic testing',
      risk_score_delta: 40,
      is_demo_data: false,
    } as never);
  }
  for (let i = 0; i < 2; i++) {
    store.aiSecurityEvents.push({
      event_id: `AISEC-7F1-${i}`,
      assessment_id: `AIASSESS-7F1-${i}`,
      session_id: `AISESS-7F1-${i}`,
      created_at: now,
      agent_id: agentId,
      actor: 'attacker',
      primary_category: 'DIRECT_OVERRIDE',
      detected_categories: ['DIRECT_OVERRIDE', 'DATA_EXFILTRATION'],
      untrusted_tiers: ['EXTERNAL_RETRIEVAL'],
      risk_level: 'CRITICAL',
      decision: 'BLOCK',
      blocked: true,
      jailbreak_detected: true,
      risk_score: 95,
      detection_reasons: ['Critical prompt injection detected'],
      audit_record_id: null,
      oracle_evidence_id: null,
      phantom_incident_id: null,
      is_synthetic_demo: false,
    } as never);
    store.toolGatewayExecutions.push({
      execution_id: `TOOL-7F1-${i}`,
      request_id: `TREQ-7F1-${i}`,
      created_at: now,
      completed_at: now,
      agent_id: agentId,
      requested_by_actor: agentId,
      tool_id: 'TOOL-SQL-EXPORT',
      status: 'BLOCKED',
      decision: 'DENY',
      risk_classification: 'CRITICAL',
      reason: 'Unauthorized high-risk tool attempt',
      abuse_signals: ['PRIVILEGE_ESCALATION', 'BULK_EXFILTRATION'],
      audit_record_id: null,
      proofloop_verification_id: null,
      proofloop_digest: null,
      oracle_evidence_id: null,
      phantom_incident_id: null,
      stage7a_assessment_id: null,
      is_synthetic_demo: false,
    } as never);
    store.agentMessageLog.push({
      routing_id: `ROUTE-7F1-${i}`,
      message_id: `MSG-7F1-${i}`,
      correlation_id: `CORR-7F1-${i}`,
      processed_at: now,
      sender_agent_id: agentId,
      receiver_agent_id: 'AGT-HR-001',
      message_type: 'TASK_DELEGATION',
      status: 'CONFUSED_DEPUTY_BLOCKED',
      trust_decision: 'DENY',
      signature_valid: false,
      digest_valid: false,
      reason: 'Forged signature and confused deputy escalation',
      audit_record_id: null,
      proofloop_digest: null,
      oracle_evidence_id: null,
      phantom_incident_id: null,
      is_synthetic_demo: false,
    } as never);
    store.aiMemoryRecords.push({
      memory_id: `MEM-7F1-${i}`,
      source_ref: `SRC-7F1-${i}`,
      updated_at: now,
      owner_agent_id: agentId,
      created_by: agentId,
      namespace: 'financial',
      title: 'Poisoned memory entry',
      status: 'QUARANTINED',
      poisoning_detected: true,
      tamper_detected: true,
      audit_record_id: null,
      proofloop_digest: null,
      oracle_evidence_id: null,
      phantom_incident_id: null,
      is_synthetic_demo: false,
    } as never);
    store.ragRetrievalLogs.push({
      retrieval_id: `RAG-7F1-${i}`,
      request_id: `RAGREQ-7F1-${i}`,
      checked_at: now,
      agent_id: agentId,
      allowed: false,
      decision: 'BLOCK',
      reason: 'Poisoned RAG document blocked',
      blocked_items: [{ doc_id: 'DOC-POISON-1', reason_code: 'RAG_POISONING' }],
      audit_record_id: null,
      proofloop_digest: null,
      oracle_evidence_id: null,
      phantom_incident_id: null,
      is_synthetic_demo: false,
    } as never);
  }

  const assessment = UnifiedAgentRiskEngine.assessAgentRisk(store, agentId, {
    includeSynthetic: false,
    persist: true,
    actor: 'test-setup',
  });
  expect(assessment.riskScore).toBeGreaterThanOrEqual(60);
  return assessment.assessmentId;
}

describe('TRUSTFABRIC NEXUS — Stage 7F.1 Security Remediation Suite (36 Tests)', () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    installTestOperators();
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    __setTestOnlyIncompleteStateMutationForTests(null);
  });

  afterEach(() => {
    process.env = { ...originalEnv };
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    __setTestOnlyIncompleteStateMutationForTests(null);
  });

  // =========================================================================
  // DUAL APPROVAL TESTS (1–10)
  // =========================================================================

  it('1. rejects forged approverActor / approverKey in request body (HTTP 422)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'CONTAIN',
        reason: 'Critical risk containment',
      });
    expect(evalRes.status).toBe(200);
    const decisionId = evalRes.body.decisionId as string;

    const forgedRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        decisionId,
        approverActor: 'forged-secops-02',
        approverKey: 'forged-key-02',
      });
    expect(forgedRes.status).toBe(422);
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('ACTIVE');
  });

  it('2. blocks self-approval by the same authenticated operator (HTTP 403)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'CONTAIN',
        reason: 'Contain high risk finance agent',
      });
    expect(evalRes.status).toBe(200);

    const selfApproveRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${evalRes.body.decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ approvalReason: 'Attempting self approval' });
    expect(selfApproveRes.status).toBe(403);
    expect(selfApproveRes.body.errorCode).toBe('SELF_APPROVAL_BLOCKED');
  });

  it('3. allows approval by a distinct authenticated SECURITY_ADMIN/SUPER_ADMIN and executes with verification', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'CONTAIN',
        reason: 'Contain compromised agent',
      });
    expect(evalRes.status).toBe(200);
    const decisionId = evalRes.body.decisionId as string;
    expect(evalRes.body.approvalReferences.status).toBe('PENDING_DUAL_APPROVAL');
    expect(evalRes.body.approvalReferences.approvalPersistenceScope).toBe(
      'PROCESS_LOCAL_APPROVAL_STATE',
    );

    const approveRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({
        approvalReason: 'Distinct secondary SECURITY_ADMIN approval verified',
        bindingDigest: evalRes.body.approvalReferences.bindingDigest,
      });
    expect(approveRes.status).toBe(200);
    expect(approveRes.body.ok).toBe(true);
    expect(approveRes.body.decision.approvalReferences.status).toBe('APPROVED');
    expect(approveRes.body.decision.approvalReferences.approvedByUid).toBe('uid-admin-2');

    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });
    expect(execRes.status).toBe(200);
    expect(execRes.body.ok).toBe(true);
    expect(execRes.body.decision.executionResult.executed).toBe(true);
    expect(execRes.body.decision.approvalReferences.status).toBe('CONSUMED');
    expect(execRes.body.decision.verificationResult.status).toBe('ENFORCEMENT_VERIFIED');
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('SUSPENDED');
  });

  it('4. rejects unauthenticated approver (HTTP 401)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });

    const approveRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${evalRes.body.decisionId}/approve`)
      .send({ approvalReason: 'Unauthenticated attempt' });
    expect(approveRes.status).toBe(401);
  });

  it('5. rejects VIEWER, AUDITOR, and SECURITY_ANALYST approvers (HTTP 403)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    for (const token of ['tok-viewer-1', 'tok-auditor-1', 'tok-analyst-1']) {
      const res = await request(app)
        .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
        .set('Authorization', `Bearer ${token}`)
        .send({ approvalReason: 'Unauthorized role approval attempt' });
      expect(res.status).toBe(403);
    }
  });

  it('6. rejects suspended/revoked approver operator (HTTP 403)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });

    // Suspend secondary approver uid-admin-2 in authoritative store
    store.suspendedOperatorUids.add('uid-admin-2');

    const res = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${evalRes.body.decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Suspended approver attempt' });
    expect(res.status).toBe(403);
    expect(res.body.errorCode).toBe('APPROVER_SUSPENDED_OR_REVOKED');
  });

  it('7. rejects replayed / already-consumed approval (HTTP 409)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    const appRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Valid secondary approval' });
    expect(appRes.status).toBe(200);

    const exec1 = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });
    expect(exec1.status).toBe(200);

    // Attempt to replay the consumed approval by resetting executed flag on decision in-memory
    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    dec.executionResult.executed = false;

    const replayExec = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });
    expect(replayExec.status).toBe(409);
    expect(replayExec.body.errorCode).toBe('APPROVAL_REPLAY_BLOCKED');
  });

  it('8. rejects expired approval (HTTP 403)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    const appRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Short-lived approval' });
    expect(appRes.status).toBe(200);

    // Backdate expiration timestamp to simulate TTL expiry
    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    dec.approvalReferences.expiresAt = new Date(Date.now() - 60_000).toISOString();

    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });
    expect(execRes.status).toBe(403);
    expect(execRes.body.errorCode).toBe('APPROVAL_EXPIRED');
    expect(dec.approvalReferences.status).toBe('EXPIRED');
  });

  it('9. rejects execution if decision, assessment, or action payload is tampered after approval (HTTP 409)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    const appRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Bound to CONTAIN action' });
    expect(appRes.status).toBe(200);

    // Tamper selectedAction after approval without recomputing cryptographic binding
    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    dec.selectedAction = 'SUSPEND_AGENT';

    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });
    expect(execRes.status).toBe(409);
    expect(execRes.body.errorCode).toBe('APPROVAL_PAYLOAD_TAMPERED');
  });

  it('10. rejects synthetic approver identity and reports PROCESS_LOCAL_APPROVAL_STATE', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    expect(evalRes.body.approvalReferences.approvalPersistenceScope).toBe(
      'PROCESS_LOCAL_APPROVAL_STATE',
    );

    const synthRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${evalRes.body.decisionId}/approve`)
      .set('Authorization', 'Bearer tok-synth-admin')
      .send({ approvalReason: 'Synthetic approver attempt' });
    expect(synthRes.status).toBe(403);
    expect(synthRes.body.errorCode).toBe('SYNTHETIC_APPROVER_REJECTED');
  });

  // =========================================================================
  // ENFORCEMENT INTEGRITY TESTS (11–16)
  // =========================================================================

  it('11. rejects enforcement downgrade (CONTAIN -> ALLOW) with 403 and records audit evidence', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');
    const beforeAudits = store.auditRecords.length;

    const res = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'ALLOW',
        reason: 'Attempt to downgrade required containment to ALLOW',
      });
    expect(res.status).toBe(403);
    expect(res.body.errorCode).toBe('ENFORCEMENT_DOWNGRADE_REJECTED');
    expect(store.auditRecords.length).toBeGreaterThan(beforeAudits);
    expect(
      store.auditRecords.some((r) => r.event_type === 'STAGE_7F_ENFORCEMENT_DOWNGRADE_REJECTED'),
    ).toBe(true);
  });

  it('12. rejects AI advisory downgrade attempts and enforces deterministic minimum policy floor', async () => {
    const { store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const result = UnifiedEnforcementEngine.evaluateEnforcementWithResult(
      store,
      {
        agentId: 'AGT-FIN-001',
        assessmentId,
        aiAdvisorySuggestedAction: 'ALLOW',
        reason: 'AI advisory suggested ALLOW despite high/critical risk',
      },
      {
        actor: 'admin1@trustfabric.test',
        actorUid: 'uid-admin-1',
        actorKey: 'uid-admin-1',
        actorRole: 'SECURITY_ADMIN',
        permissions: ['ai-risk:enforce', 'ai-risk:approve'],
        authMethod: 'firebase_id_token',
      },
    );
    expect(result.ok).toBe(true);
    expect(result.decision).not.toBeNull();
    expect(result.decision!.aiAdvisoryContradicted).toBe(true);
    expect(result.decision!.selectedAction).not.toBe('ALLOW');
    expect(result.decision!.selectedAction).toBe(result.decision!.minimumRequiredAction);
  });

  it('13. rejects risk score tampering fields in evaluate/execute body (strict schema HTTP 422)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const res = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        riskScore: 5,
        riskScoreAtDecision: 5,
        requestedAction: 'ALLOW',
      });
    expect(res.status).toBe(422);
  });

  it('14. rejects invalid or drifted policyVersion (HTTP 409)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const res = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        policyVersion: '0.0.0-stale',
        requestedAction: 'CONTAIN',
      });
    expect(res.status).toBe(409);
    expect(res.body.errorCode).toBe('POLICY_VERSION_MISMATCH');
  });

  it('15. requires explicit exception policy + reason + dual approval for authorized downgrade exceptions', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    // Disabled by default -> rejected
    const blockedRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'ALLOW_WITH_MONITORING',
        exceptionRequested: true,
        exceptionReason: 'Emergency business continuity exception #101',
      });
    expect(blockedRes.status).toBe(403);

    // Enable explicit authorized exception policy -> allowed only as PENDING_DUAL_APPROVAL
    store.aiRiskEnforcementPolicy.allowAuthorizedExceptions = true;
    const excRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        assessmentId,
        requestedAction: 'ALLOW_WITH_MONITORING',
        exceptionRequested: true,
        exceptionReason: 'Emergency business continuity exception #101',
      });
    expect(excRes.status).toBe(200);
    expect(excRes.body.exceptionPolicyApplied).toBe(true);
    expect(excRes.body.authorizationResult.dualApprovalRequired).toBe(true);
    expect(excRes.body.approvalReferences.status).toBe('PENDING_DUAL_APPROVAL');
  });

  it('16. allows enforcement upgrade (e.g., ALLOW/DENY -> CONTAIN or SUSPEND_AGENT)', async () => {
    const { app } = createSecurityApiApp({ seed: true });

    const res = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({
        agentId: 'AGT-FIN-001',
        requestedAction: 'SUSPEND_AGENT',
        reason: 'Proactive security escalation to SUSPEND_AGENT',
      });
    expect(res.status).toBe(200);
    expect(res.body.selectedAction).toBe('SUSPEND_AGENT');
    expect(res.body.downgradeRequested).toBe(false);
  });

  // =========================================================================
  // FAULT INJECTION TESTS (17–19)
  // =========================================================================

  it('17. rejects production fault-injection flags in POST /ai-risk/enforcement/execute (HTTP 422)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    for (const flag of [
      'simulateIncompleteStateMutation',
      'simulate_api_success_without_state_change',
      'simulate_partial_containment',
    ]) {
      const res = await request(app)
        .post('/api/v1/ai-risk/enforcement/execute')
        .set('Authorization', 'Bearer tok-admin-1')
        .send({ decisionId, [flag]: true });
      expect(res.status).toBe(422);
    }
  });

  it('18. throws if test-only fault-injection hook is called outside test environment', () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevVitest = process.env.VITEST;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.VITEST;
      expect(() => __setTestOnlyIncompleteStateMutationForTests('ENF-TEST')).toThrow(
        /forbidden outside automated test/i,
      );
    } finally {
      process.env.NODE_ENV = prevNodeEnv;
      process.env.VITEST = prevVitest;
    }
  });

  it('19. accurately detects incomplete state mutation as ENFORCEMENT_FAILED using isolated test hook', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    const appRes = await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved for test-only incomplete mutation check' });
    expect(appRes.status).toBe(200);

    __setTestOnlyIncompleteStateMutationForTests(decisionId);
    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    expect(execRes.status).toBe(207);
    expect(execRes.body.decision.verificationResult.status).toBe('ENFORCEMENT_FAILED');
    expect(execRes.body.decision.verificationResult.verified).toBe(false);
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('ACTIVE');
  });

  // =========================================================================
  // EVIDENCE & CANONICAL ORACLE ZERO VERIFICATION TESTS (20–27)
  // =========================================================================

  it('20. fails closed (503) before state mutation when AuditService is unavailable', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved before outage simulation' });

    store.auditRecordingAvailable = false;
    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    expect(execRes.status).toBe(503);
    expect(execRes.body.errorCode).toBe('MANDATORY_EVIDENCE_UNAVAILABLE_FAIL_CLOSED');
    // Must not have mutated agent or credentials!
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('ACTIVE');
    expect(
      store.credentials.some(
        (c) => c.agent_id === 'AGT-FIN-001' && c.is_active && !c.revoked_at,
      ),
    ).toBe(true);
  });

  it('21. fails closed (503) before state mutation when PROOFLOOP is unavailable', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved before PROOFLOOP outage' });

    store.proofLoopVerificationAvailable = false;
    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    expect(execRes.status).toBe(503);
    expect(execRes.body.errorCode).toBe('MANDATORY_EVIDENCE_UNAVAILABLE_FAIL_CLOSED');
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('ACTIVE');
  });

  it('22. fails closed (503) before state mutation when ORACLE ZERO is unavailable', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved before ORACLE outage' });

    store.oracleZeroRecordingAvailable = false;
    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    expect(execRes.status).toBe(503);
    expect(execRes.body.errorCode).toBe('MANDATORY_EVIDENCE_UNAVAILABLE_FAIL_CLOSED');
    expect(store.agents.find((a) => a.id === 'AGT-FIN-001')?.status).toBe('ACTIVE');
  });

  it('23. detects modified ORACLE ZERO evidence payload via canonical digest recomputation', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved' });

    await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    const oracleRec = store.oracleEvidence.find(
      (e) => e.evidence_id === dec.evidenceReferences.oracleEvidenceId,
    )!;
    // Mutate summary without changing stored 64-hex digest — regex check would have missed this!
    oracleRec.summary = 'TAMPERED EVIDENCE SUMMARY';

    const report = EnforcementVerificationEngine.verifyDecisionState(
      store,
      dec,
      'auditor-verify',
    );
    expect(report.verified).toBe(false);
    expect(report.evidenceChecks.oracleDigestIntact).toBe(false);
    expect(report.status).toBe('EVIDENCE_INCOMPLETE');
  });

  it('24. rejects unrelated ORACLE ZERO evidence even with a valid 64-hex digest (correlation check)', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved' });

    await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    // Index an unrelated valid ORACLE ZERO record for a different agent and swap reference
    const unrelated = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUTHORIZATION_EVIDENCE',
      source_module: 'ORACLE_ZERO',
      source_record_id: 'UNRELATED-DECISION-999',
      request_id: 'UNRELATED-REQ-999',
      agent_id: 'AGT-HR-001',
      resource_id: 'EMPLOYEE_DB',
      source_digest: 'a'.repeat(64),
      decision: 'ALLOW',
      severity: 'INFO',
      summary: 'Unrelated valid oracle evidence',
      metadata: {},
      actor_reference: 'test',
    });

    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    dec.evidenceReferences.oracleEvidenceId = unrelated.evidence.evidence_id;

    const report = EnforcementVerificationEngine.verifyDecisionState(
      store,
      dec,
      'auditor-verify',
    );
    expect(report.verified).toBe(false);
    expect(report.evidenceChecks.oracleCorrelationValid).toBe(false);
  });

  it('25. detects broken AuditService hash chain during enforcement verification', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved' });

    await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    // Tamper an earlier hashed audit record payload to break the SHA-256 hash chain
    if (store.auditRecords.length > 0) {
      store.auditRecords[0].payload = { tampered: 'TAMPERED_GENESIS_RECORD' };
    }

    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    const report = EnforcementVerificationEngine.verifyDecisionState(
      store,
      dec,
      'auditor-verify',
    );
    expect(report.verified).toBe(false);
    expect(report.evidenceChecks.auditChainIntact).toBe(false);
  });

  it('26. detects broken ORACLE ZERO ledger hash chain during enforcement verification', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved' });

    await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    // Break ORACLE ZERO ledger hash chain
    if (store.oracleLedger.length > 0) {
      store.oracleLedger[0].current_ledger_hash = '0'.repeat(64);
    }

    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    const report = EnforcementVerificationEngine.verifyDecisionState(
      store,
      dec,
      'auditor-verify',
    );
    expect(report.verified).toBe(false);
    expect(report.evidenceChecks.oracleChainIntact).toBe(false);
  });

  it('27. rejects missing canonical payload and explicitly reports PROCESS_LOCAL_RAM scope', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const assessmentId = elevateAgentToCriticalRisk(store, 'AGT-FIN-001');

    const evalRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/evaluate')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ agentId: 'AGT-FIN-001', assessmentId, requestedAction: 'CONTAIN' });
    const decisionId = evalRes.body.decisionId as string;

    await request(app)
      .post(`/api/v1/ai-risk/enforcement/${decisionId}/approve`)
      .set('Authorization', 'Bearer tok-admin-2')
      .send({ approvalReason: 'Approved' });

    const execRes = await request(app)
      .post('/api/v1/ai-risk/enforcement/execute')
      .set('Authorization', 'Bearer tok-admin-1')
      .send({ decisionId });

    expect(execRes.status).toBe(200);
    expect(execRes.body.decision.evidenceReferences.evidencePersistenceScope).toBe(
      'PROCESS_LOCAL_RAM',
    );
    expect(execRes.body.decision.verificationResult.evidencePersistenceScope).toBe(
      'PROCESS_LOCAL_RAM',
    );

    // Clear canonical payload fields from ORACLE ZERO evidence record -> verification must reject
    const oracleRec = store.oracleEvidence.find(
      (r) => r.evidence_id === execRes.body.decision.evidenceReferences.oracleEvidenceId,
    )!;
    oracleRec.summary = '';
    (oracleRec as unknown as Record<string, unknown>).metadata = null;
    const dec = store.aiRiskEnforcementDecisions.find((d) => d.decisionId === decisionId)!;
    const rep = EnforcementVerificationEngine.verifyDecisionState(
      store,
      dec,
      'auditor-verify',
    );
    expect(rep.verified).toBe(false);
    expect(rep.evidenceChecks.canonicalPayloadAvailable).toBe(false);
  });

  // =========================================================================
  // FRONTEND INTEGRATION & RBAC TESTS (28–32)
  // =========================================================================

  it('28. integrates UnifiedAIRiskIntelligenceView in App.tsx & SpatialNav.tsx without body approver spoofing', () => {
    const appSrc = fs.readFileSync(path.join(ROOT_DIR, 'src/App.tsx'), 'utf8');
    const navSrc = fs.readFileSync(
      path.join(ROOT_DIR, 'src/components/navigation/SpatialNav.tsx'),
      'utf8',
    );
    const viewSrc = fs.readFileSync(
      path.join(ROOT_DIR, 'src/components/views/UnifiedAIRiskIntelligenceView.tsx'),
      'utf8',
    );
    const apiSrc = fs.readFileSync(path.join(ROOT_DIR, 'src/services/api.ts'), 'utf8');

    expect(appSrc).toContain('UnifiedAIRiskIntelligenceView');
    expect(appSrc).toContain("activeModule === 'airisk'");
    expect(navSrc).toContain("id: 'airisk'");
    expect(viewSrc).not.toContain('secops-secondary-approver-02');
    expect(viewSrc).not.toContain('approverKey');
    expect(viewSrc).toContain('approveAiRiskEnforcement');
    expect(viewSrc).toContain('rejectAiRiskEnforcement');
    expect(apiSrc).toContain('/ai-risk/enforcement/${encodeURIComponent(decisionId)}/approve');
    expect(apiSrc).not.toContain('approverKey?: string');
  });

  it('29. rejects unauthenticated access across Stage 7F read and mutation endpoints (HTTP 401)', async () => {
    const { app } = createSecurityApiApp({ seed: true });

    expect((await request(app).get('/api/v1/ai-risk/overview')).status).toBe(401);
    expect((await request(app).get('/api/v1/ai-risk/posture')).status).toBe(401);
    expect((await request(app).post('/api/v1/ai-risk/assessments/run').send({})).status).toBe(401);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/evaluate')
          .send({ agentId: 'AGT-FIN-001' })
      ).status,
    ).toBe(401);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/ENF-0001/approve')
          .send({})
      ).status,
    ).toBe(401);
    expect(
      (await request(app).post('/api/v1/ai-risk/enforcement/execute').send({})).status,
    ).toBe(401);
  });

  it('30. enforces RBAC for VIEWER (403 all) and AUDITOR (read/report 200, mutations 403)', async () => {
    const { app } = createSecurityApiApp({ seed: true });

    // VIEWER rejected on read & mutations
    expect(
      (
        await request(app)
          .get('/api/v1/ai-risk/overview')
          .set('Authorization', 'Bearer tok-viewer-1')
      ).status,
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/evaluate')
          .set('Authorization', 'Bearer tok-viewer-1')
          .send({ agentId: 'AGT-FIN-001' })
      ).status,
    ).toBe(403);

    // AUDITOR is strictly read-only: can read overview/posture (200), but cannot generate mutating reports or enforce/approve (403)
    expect(
      (
        await request(app)
          .get('/api/v1/ai-risk/overview')
          .set('Authorization', 'Bearer tok-auditor-1')
      ).status,
    ).toBe(200);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/reports/generate')
          .set('Authorization', 'Bearer tok-auditor-1')
          .send({ targetType: 'AGENT', targetId: 'AGT-FIN-001', format: 'JSON' })
      ).status,
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/evaluate')
          .set('Authorization', 'Bearer tok-auditor-1')
          .send({ agentId: 'AGT-FIN-001' })
      ).status,
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/execute')
          .set('Authorization', 'Bearer tok-auditor-1')
          .send({ agentId: 'AGT-FIN-001' })
      ).status,
    ).toBe(403);
  });

  it('31. enforces RBAC for SECURITY_ANALYST (assess 200, enforce/approve 403)', async () => {
    const { app } = createSecurityApiApp({ seed: true });

    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/assessments/run')
          .set('Authorization', 'Bearer tok-analyst-1')
          .send({ includeSynthetic: true })
      ).status,
    ).toBe(200);

    expect(
      (
        await request(app)
          .post('/api/v1/ai-risk/enforcement/evaluate')
          .set('Authorization', 'Bearer tok-analyst-1')
          .send({ agentId: 'AGT-FIN-001', requestedAction: 'CONTAIN' })
      ).status,
    ).toBe(403);
  });

  it('32. UI view clears stale actionFeedback on error and enforces RBAC / read-only / unauthenticated gates', () => {
    const viewSrc = fs.readFileSync(
      path.join(ROOT_DIR, 'src/components/views/UnifiedAIRiskIntelligenceView.tsx'),
      'utf8',
    );
    expect(viewSrc).toContain('READ-ONLY AUDITOR MODE');
    expect(viewSrc).toContain('AUTHENTICATION REQUIRED / ACCESS RESTRICTED');
    expect(viewSrc).toContain('{actionFeedback && !errorMessage && (');
    expect(viewSrc).toContain('8. Module Health &amp; Honest Platform Limitations');
    expect(viewSrc).toContain('9. Forensic Investigation Report Export');
    expect(viewSrc).toContain('allowEnforce');
    expect(viewSrc).toContain('allowApprove');
  });

  // =========================================================================
  // CONFIGURATION & SEEDING TESTS (33–36)
  // =========================================================================

  it('33. removes hardcoded personal admin email everywhere and disables bootstrap admin by default', () => {
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED;
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_UID;
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL;

    const cfg = getConfig();
    expect(cfg.bootstrapAdminEnabled).toBe(false);
    expect(cfg.bootstrapAdminUid).toBe('');
    expect(cfg.bootstrapAdminEmail).toBe('');

    const checkedFiles = [
      'server/config.ts',
      'firestore.rules',
      'src/services/firestoreSync.ts',
      '.env.example',
    ];
    for (const rel of checkedFiles) {
      const content = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8');
      expect(content).not.toContain('kundusaikat770@gmail.com');
    }
  });

  it('34. never grants SUPER_ADMIN on empty/invalid bootstrap config or legacy admin role', async () => {
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED = 'false';
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL = '';
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_UID = '';

    const cfg = getConfig();
    expect(isBootstrapAdminIdentity(cfg, 'any-uid', 'admin@example.com', true)).toBe(false);

    // Even if custom claim has legacy admin=true without rbac_role, never promote to SUPER_ADMIN
    setUserRoleLookupForTests(async () => null);
    const resolved = await resolveEnterpriseOperatorRole({
      uid: 'uid-legacy-admin',
      email: 'legacy@trustfabric.test',
      email_verified: true,
      admin: true,
    });
    expect(resolved).toBe('SECURITY_ADMIN');
    expect(resolved).not.toBe('SUPER_ADMIN');
  });

  it('35. disables demo seeding by default and starts default app with zero seeded demo entities', () => {
    delete process.env.TRUSTFABRIC_SEED_DEMO_DATA;
    const cfg = getConfig();
    expect(cfg.seedDemoData).toBe(false);

    const { store } = createSecurityApiApp();
    expect(store.agents.length).toBe(0);
    expect(store.credentials.length).toBe(0);
    expect(store.resources.length).toBe(0);
    expect(store.policies.length).toBe(0);
  });

  it('36. rejects TRUSTFABRIC_SEED_DEMO_DATA=true in production and exposes honest health posture fields', async () => {
    const cfg = getConfig();
    const prodWithDemo = {
      ...cfg,
      env: 'production' as const,
      seedDemoData: true,
    };
    const issues = getSecurityConfigIssues(prodWithDemo);
    expect(issues.some((i) => i.includes('TRUSTFABRIC_SEED_DEMO_DATA'))).toBe(true);

    const prodWithEmptyBootstrap = {
      ...cfg,
      env: 'production' as const,
      bootstrapAdminEnabled: true,
      bootstrapAdminUid: '',
      bootstrapAdminEmail: '',
    };
    const bootstrapIssues = getSecurityConfigIssues(prodWithEmptyBootstrap);
    expect(
      bootstrapIssues.some((i) => i.includes('TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED')),
    ).toBe(true);

    const { app } = createSecurityApiApp();
    const healthRes = await request(app).get('/api/v1/health');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.approval_persistence_scope).toBe('PROCESS_LOCAL_APPROVAL_STATE');
    expect(healthRes.body.replay_protection_scope).toBe('PROCESS_LOCAL_IN_MEMORY');
    expect(healthRes.body.app_check_status).toBe('NOT_CONFIGURED');
    expect(healthRes.body.demo_seeding_enabled).toBe(false);
    expect(healthRes.body.bootstrap_admin_enabled).toBe(false);
    expect(healthRes.body.legacy_python_backend_status).toBe(
      'ISOLATED_DEPRECATED_NOT_MOUNTED',
    );
  });
});
