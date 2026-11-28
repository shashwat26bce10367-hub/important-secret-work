import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { generateAgentSecret } from '../server/security/credentials.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { IdentityService } from '../server/services/identityService.ts';
import {
  type PhantomNetMutationBundle,
  type PhantomNetRehydrateData,
  RecoveryIntegrityError,
  loadPhantomNetFromFirestoreRest,
  setPhantomNetRestTransportForTests,
} from '../server/services/phantomNetPersistence.ts';
import {
  PROOFLOOP_GENESIS_DIGEST,
  ProofLoopIntegrityService,
} from '../server/services/proofloop/proofLoopIntegrityService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
import { TrustFabricStore } from '../server/store.ts';

const ADMIN_KEY = 'tf_admin_dev_change_me_before_prod';
const BOOTSTRAP_ADMIN_EMAIL = 'superadmin@trustfabric.test';

async function getAdminBearer(
  app: ReturnType<typeof createSecurityApiApp>['app']
): Promise<string> {
  const res = await request(app)
    .post('/api/v1/auth/admin/session')
    .send({ admin_key: ADMIN_KEY });
  expect(res.status).toBe(200);
  return res.body.token;
}

describe('TRUSTFABRIC Phase 6 — PROOFLOOP Independent Security Verification & Evidence Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    resetRateLimitersForTests();
    setPhantomNetRestTransportForTests(null);
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'valid-admin-firebase-token') {
        return {
          uid: 'uid-admin-pl',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'valid-user-firebase-token') {
        return {
          uid: 'uid-user-pl',
          email: 'viewer@example.com',
          email_verified: true,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-admin-pl' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setPhantomNetRestTransportForTests(null);
  });

  it('1. Authorized Finance Agent request -> Gateway ALLOW & PROOFLOOP VERIFIED with linked audit record', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Reconcile daily treasury ledger',
        request_id: 'REQ-PL-01-AUTH',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('ALLOW');
    expect(gwRes.body.modules_checked).toContain('PROOFLOOP');
    expect(gwRes.body.module_statuses.PROOFLOOP).toBe('VERIFIED');
    expect(gwRes.body.proofloop_verification_id).toMatch(/^PLV-/);
    expect(gwRes.body.proofloop_digest).toMatch(/^[a-f0-9]{64}$/);

    const token = await getAdminBearer(app);
    const recRes = await request(app)
      .get(`/api/v1/proofloop/records/${gwRes.body.proofloop_verification_id}`)
      .set('Authorization', `Bearer ${token}`);

    expect(recRes.status).toBe(200);
    expect(recRes.body.verification_status).toBe('VERIFIED');
    expect(recRes.body.original_gateway_decision).toBe('ALLOW');
    expect(recRes.body.identity_verification.status).toBe('PASS');
    expect(recRes.body.credential_verification.status).toBe('PASS');
    expect(recRes.body.authorization_verification.status).toBe('PASS');
    expect(recRes.body.data_security_verification.status).toBe('PASS');
    expect(recRes.body.decision_consistency.status).toBe('PASS');
    expect(recRes.body.audit_integrity_verification.status).toBe('PASS');
    expect(recRes.body.failed_checks).toEqual([]);
    expect(recRes.body.incomplete_checks).toEqual([]);
    expect(recRes.body.evidence_references.audit_record_id).toBe(
      gwRes.body.audit_record_id
    );
    expect(recRes.body.previous_evidence_digest).toBe(PROOFLOOP_GENESIS_DIGEST);

    // Ensure AuditRecord links to verification_id without breaking AuditService.verifyAuditChain
    const auditRec = store.auditRecords.find(
      (a) => a.id === gwRes.body.audit_record_id
    )!;
    expect(auditRec.proofloop_verification_id).toBe(
      gwRes.body.proofloop_verification_id
    );

    const integrityRes = await request(app)
      .post('/api/v1/proofloop/verify-integrity')
      .set('Authorization', `Bearer ${token}`);
    expect(integrityRes.status).toBe(200);
    expect(integrityRes.body.valid).toBe(true);
    expect(integrityRes.body.audit_chain_valid).toBe(true);
  });

  it('2. Unauthorized Research Agent access to FINANCIAL_DB -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Unauthorized financial query probe',
        request_id: 'REQ-PL-02-UNAUTH',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.original_gateway_decision).toBe('DENY');
    expect(record.authorization_verification.status).toBe('PASS');
    expect(record.decision_consistency.status).toBe('PASS');
    expect(record.threat_verification.status).toBe('PASS');
    expect(record.evidence_references.threat_event_ids.length).toBeGreaterThanOrEqual(1);
  });

  it('3. Revoked credential -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const opsAgent = IdentityService.getAgent(store, 'AGT-OPS-001')!;
    const { credential, rawSecret } = IdentityService.issueCredential(
      store,
      opsAgent,
      30,
      'test'
    );
    IdentityService.revokeCredential(store, opsAgent.id, credential.id, 'Compromised');

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', rawSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Revoked key test',
        request_id: 'REQ-PL-03-REVOKED',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.credential_verification.status).toBe('PASS');
    expect(record.credential_verification.details.credential_revoked).toBe(true);
    expect(record.decision_consistency.status).toBe('PASS');
  });

  it('4. Expired credential -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const generated = generateAgentSecret('tf_exp');
    store.credentials.push({
      id: 'CRD-PL-EXPIRED',
      agent_id: 'AGT-OPS-001',
      key_prefix: generated.keyPrefix,
      salt: generated.salt,
      secret_hash: generated.secretHash,
      is_active: true,
      issued_by: 'test',
      created_at: '2024-01-01T00:00:00.000Z',
      expires_at: '2024-01-02T00:00:00.000Z',
      revoked_at: null,
      revocation_reason: null,
    });

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', generated.rawSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Expired key test',
        request_id: 'REQ-PL-04-EXPIRED',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.credential_verification.status).toBe('PASS');
    expect(record.credential_verification.details.credential_expired).toBe(true);
  });

  it('5. Impersonation attempt -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Impersonation probe',
        request_id: 'REQ-PL-05-IMPERSONATE',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.credential_verification.details.impersonation_detected).toBe(true);
    expect(record.threat_verification.status).toBe('PASS');
  });

  it('6. Unapproved confidential export -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        destination: 'untrusted-external-drop.io',
        purpose: 'Unapproved exfiltration attempt',
        request_id: 'REQ-PL-06-EXFIL',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.data_security_verification.status).toBe('PASS');
    expect(record.data_security_verification.details.destination_approved).toBe(false);
    expect(record.threat_verification.status).toBe('PASS');
  });

  it('7. PHANTOMNET decoy access -> Gateway DENY & PROOFLOOP VERIFIED with decoy threat correlation', async () => {
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Probe decoy trap',
        request_id: 'REQ-PL-07-DECOY',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.data_security_verification.details.resource_is_decoy).toBe(true);
    expect(record.threat_verification.status).toBe('PASS');
    expect(record.evidence_references.incident_ids.length).toBeGreaterThanOrEqual(1);
  });

  it('8. Suspended agent request -> Gateway DENY & PROOFLOOP VERIFIED', async () => {
    const opsAgent = IdentityService.getAgent(store, 'AGT-OPS-001')!;
    const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;
    IdentityService.updateAgent(store, opsAgent, { status: 'SUSPENDED' });

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', opsSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Suspended agent access attempt',
        request_id: 'REQ-PL-08-SUSPENDED',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.proofloop_status).toBe('VERIFIED');

    const record = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(record.identity_verification.status).toBe('PASS');
    expect(record.identity_verification.details.agent_status).toBe('SUSPENDED');
  });

  it('9. Missing identity evidence -> VERIFICATION_INCOMPLETE (never falsely VERIFIED)', async () => {
    const token = await getAdminBearer(app);
    const res = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-09-MISSING-ID',
        evidence_override: {
          agent_id: 'AGT-FIN-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'DENY',
          identity_evidence_present: false,
          credential_checked: false,
        },
      });

    expect(res.status).toBe(201);
    expect(res.body.verification_status).toBe('VERIFICATION_INCOMPLETE');
    expect(res.body.identity_verification.status).toBe('NOT_VERIFIED');
    expect(
      res.body.incomplete_checks.some((c: string) =>
        c.startsWith('identity_verification')
      )
    ).toBe(true);
  });

  it('10. Inconsistent authorization evidence (ALLOW without valid authorization) -> VERIFICATION_FAILED', async () => {
    const token = await getAdminBearer(app);

    // Case A: ALLOW with contradicted permission_ok: false
    const failRes = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-10-INCONSISTENT',
        evidence_override: {
          agent_id: 'AGT-RES-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'ALLOW',
          identity_evidence_present: true,
          identity_ok: true,
          credential_checked: true,
          credential_valid: true,
          authorization_evidence_present: true,
          permission_ok: false,
          datashadow_evidence_present: true,
          datashadow_allowed: true,
        },
      });

    expect(failRes.status).toBe(201);
    expect(failRes.body.verification_status).toBe('VERIFICATION_FAILED');
    expect(failRes.body.authorization_verification.status).toBe('FAIL');
    expect(failRes.body.decision_consistency.status).toBe('FAIL');
    expect(failRes.body.original_gateway_decision).toBe('ALLOW');

    // Case B: ALLOW with completely missing authorization evidence must NEVER be VERIFIED
    const missingAuthzRes = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-10B-NO-AUTHZ',
        evidence_override: {
          agent_id: 'AGT-RES-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'ALLOW',
          identity_evidence_present: true,
          identity_ok: true,
          credential_checked: true,
          credential_valid: true,
          authorization_evidence_present: false,
          datashadow_evidence_present: true,
          datashadow_allowed: true,
        },
      });

    expect(missingAuthzRes.status).toBe(201);
    expect(missingAuthzRes.body.verification_status).not.toBe('VERIFIED');
    expect(['VERIFICATION_FAILED', 'VERIFICATION_INCOMPLETE']).toContain(
      missingAuthzRes.body.verification_status
    );
  });

  it('11. Missing audit record -> VERIFICATION_INCOMPLETE (audit check NOT_VERIFIED)', async () => {
    const token = await getAdminBearer(app);
    const res = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-11-NO-AUDIT',
        evidence_override: {
          agent_id: 'AGT-FIN-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'ALLOW',
          identity_evidence_present: true,
          identity_ok: true,
          credential_checked: true,
          credential_valid: true,
          authorization_evidence_present: true,
          permission_ok: true,
          datashadow_evidence_present: true,
          datashadow_allowed: true,
          policy_id: 'POL-FIN-ALLOW',
          audit_record_id: null,
          require_audit_record: true,
        },
      });

    expect(res.status).toBe(201);
    expect(res.body.verification_status).toBe('VERIFICATION_INCOMPLETE');
    expect(res.body.audit_integrity_verification.status).toBe('NOT_VERIFIED');
    expect(
      res.body.incomplete_checks.some((c: string) =>
        c.startsWith('audit_integrity_verification')
      )
    ).toBe(true);
  });

  it('12. Tampered evidence digest -> INTEGRITY_ERROR & integrity incident created (never silently repaired)', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Tamper detection test',
        request_id: 'REQ-PL-12-TAMPER',
      });
    expect(gwRes.status).toBe(200);

    // Mutate stored verification record after sealing
    const target = store.proofLoopRecords.find(
      (r) => r.verification_id === gwRes.body.proofloop_verification_id
    )!;
    const originalDigest = target.evidence_digest;
    target.resource_id = 'TAMPERED_DB';

    const token = await getAdminBearer(app);
    const verifyRes = await request(app)
      .post('/api/v1/proofloop/verify-integrity')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.status).toBe('INTEGRITY_ERROR');
    expect(verifyRes.body.modified_records.length).toBe(1);
    expect(verifyRes.body.modified_records[0].verification_id).toBe(
      target.verification_id
    );
    expect(verifyRes.body.incidents_generated).toBeGreaterThanOrEqual(1);

    // Digest must NOT be silently overwritten/repaired
    expect(target.evidence_digest).toBe(originalDigest);

    const incRes = await request(app)
      .get('/api/v1/proofloop/integrity-incidents')
      .set('Authorization', `Bearer ${token}`);
    expect(incRes.status).toBe(200);
    expect(incRes.body.incidents.some((i: { failure_type: string }) => i.failure_type === 'MODIFIED_RECORD')).toBe(
      true
    );
  });

  it('13. Broken previous-hash link / missing record -> INTEGRITY_ERROR & incident created', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    for (let i = 1; i <= 3; i += 1) {
      const gw = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: `Chain link test ${i}`,
          request_id: `REQ-PL-13-CHAIN-${i}`,
        });
      expect(gw.status).toBe(200);
    }

    // Delete middle record to simulate missing record & broken link
    store.proofLoopRecords.splice(1, 1);

    const token = await getAdminBearer(app);
    const verifyRes = await request(app)
      .post('/api/v1/proofloop/verify-integrity')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.status).toBe('INTEGRITY_ERROR');
    expect(verifyRes.body.broken_links.length).toBeGreaterThanOrEqual(1);
    expect(verifyRes.body.missing_records.length).toBeGreaterThanOrEqual(1);
  });

  it('14. Duplicate verification_id & replayed submission_nonce -> safely rejected with HTTP 409', async () => {
    const token = await getAdminBearer(app);

    const first = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-14-DUP-A',
        verification_id: 'PLV-FIXED-0001',
        submission_nonce: 'nonce_pl_unique_0001',
        evidence_override: {
          agent_id: 'AGT-FIN-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'DENY',
          identity_evidence_present: true,
          identity_ok: false,
          credential_checked: true,
          credential_valid: false,
        },
      });
    expect(first.status).toBe(201);

    // Duplicate verification_id must return 409
    const dupId = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-14-DUP-B',
        verification_id: 'PLV-FIXED-0001',
        submission_nonce: 'nonce_pl_unique_0002',
        evidence_override: {
          agent_id: 'AGT-FIN-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'DENY',
        },
      });
    expect(dupId.status).toBe(409);

    // Replayed submission_nonce must return 409
    const dupNonce = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-14-DUP-C',
        verification_id: 'PLV-FIXED-0002',
        submission_nonce: 'nonce_pl_unique_0001',
        evidence_override: {
          agent_id: 'AGT-FIN-001',
          resource_id: 'FINANCIAL_DB',
          action: 'read',
          original_gateway_decision: 'DENY',
        },
      });
    expect(dupNonce.status).toBe(409);

    // Replayed request_id without allow_reverify must return 409
    const dupReq = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-PL-14-DUP-A',
        submission_nonce: 'nonce_pl_unique_0003',
      });
    expect(dupReq.status).toBe(409);
  });

  it('15. Unauthorized access to all 8 /api/v1/proofloop/* endpoints -> HTTP 401 (no auth) & 403 (non-admin user)', async () => {
    const endpoints: Array<{ method: 'get' | 'post'; path: string; body?: object }> = [
      { method: 'get', path: '/api/v1/proofloop/health' },
      {
        method: 'post',
        path: '/api/v1/proofloop/verify',
        body: { request_id: 'REQ-UNAUTH-01' },
      },
      { method: 'get', path: '/api/v1/proofloop/records' },
      { method: 'get', path: '/api/v1/proofloop/records/PLV-0001' },
      { method: 'post', path: '/api/v1/proofloop/verify-integrity' },
      { method: 'get', path: '/api/v1/proofloop/statistics' },
      { method: 'get', path: '/api/v1/proofloop/failed-checks' },
      { method: 'get', path: '/api/v1/proofloop/integrity-incidents' },
    ];

    for (const ep of endpoints) {
      const noAuth = await request(app)[ep.method](ep.path).send(ep.body);
      expect(noAuth.status).toBe(401);

      const nonAdmin = await request(app)
        [ep.method](ep.path)
        .set('Authorization', 'Bearer valid-user-firebase-token')
        .send(ep.body);
      expect(nonAdmin.status).toBe(403);
    }

    // Verified Firebase Admin token succeeds on health
    const adminOk = await request(app)
      .get('/api/v1/proofloop/health')
      .set('Authorization', 'Bearer valid-admin-firebase-token');
    expect(adminOk.status).toBe(200);
    expect(adminOk.body.autonomous_durable_persistence).toBe(false);
    expect(adminOk.body.survives_autonomous_server_restart).toBe(false);
  });

  it('16. Concurrent verification creation preserves a strict linear hash chain with zero forks or duplicate IDs', async () => {
    const token = await getAdminBearer(app);
    const promises = Array.from({ length: 8 }, (_, idx) =>
      request(app)
        .post('/api/v1/proofloop/verify')
        .set('Authorization', `Bearer ${token}`)
        .send({
          request_id: `REQ-PL-CONC-${idx + 1}`,
          submission_nonce: `nonce_conc_${idx + 1}_abcdefgh`,
          evidence_override: {
            agent_id: 'AGT-FIN-001',
            resource_id: 'FINANCIAL_DB',
            action: 'read',
            original_gateway_decision: 'DENY',
            identity_evidence_present: true,
            identity_ok: false,
            credential_checked: true,
            credential_valid: false,
          },
        })
    );

    const results = await Promise.all(promises);
    for (const r of results) {
      expect(r.status).toBe(201);
    }

    const report = ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: false,
    });
    expect(report.valid).toBe(true);
    expect(report.total_records).toBe(8);
    expect(report.broken_links).toEqual([]);
    expect(report.duplicate_ids).toEqual([]);
  });

  it('17. PROOFLOOP never overrides Security Gateway DENY into ALLOW or grants permissions', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const permsBefore = store.permissions.length;

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'delete',
        purpose: 'Verify PROOFLOOP read-only boundary',
        request_id: 'REQ-PL-17-NO-OVERRIDE',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(store.permissions.length).toBe(permsBefore);
    const plRec = ProofLoopService.getRecordById(
      store,
      gwRes.body.proofloop_verification_id
    )!;
    expect(plRec.original_gateway_decision).toBe('DENY');
  });

  it('18. Secure Data Receiver automatically produces PROOFLOOP records on both ALLOW and DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    // Authorized internal export -> ALLOW
    const allowRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-PL-18-ING-ALLOW',
        nonce: 'nonce_pl_ing_allow_001',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        resource_code: 'FINANCIAL_DB',
        data_classification: 'CONFIDENTIAL',
        timestamp: new Date().toISOString(),
        payload: { report: 'quarterly-summary' },
      });
    expect(allowRes.status).toBe(200);
    expect(allowRes.body.decision).toBe('ALLOW');

    // Unapproved destination -> DENY
    const denyRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-PL-18-ING-DENY',
        nonce: 'nonce_pl_ing_deny_001',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-UNAPPROVED-EXT',
        resource_code: 'FINANCIAL_DB',
        data_classification: 'CONFIDENTIAL',
        timestamp: new Date().toISOString(),
        payload: { secret: 'confidential-export' },
      });
    expect(denyRes.status).toBe(403);
    expect(denyRes.body.decision).toBe('DENY');

    const allowPl = store.proofLoopRecords.find(
      (r) => r.request_id === 'REQ-PL-18-ING-ALLOW'
    );
    const denyPl = store.proofLoopRecords.find(
      (r) => r.request_id === 'REQ-PL-18-ING-DENY'
    );
    expect(allowPl).toBeDefined();
    expect(allowPl!.source_channel).toBe('SECURE_INGEST');
    expect(allowPl!.verification_status).toBe('VERIFIED');
    expect(denyPl).toBeDefined();
    expect(denyPl!.source_channel).toBe('SECURE_INGEST');
    expect(denyPl!.verification_status).toBe('VERIFIED');
  });

  it('19. Operator Firestore REST persistence commits PROOFLOOP chain and recovery fails closed on tampered chain', async () => {
    let savedProofLoop: PhantomNetRehydrateData['proofLoopVerifications'] = [];
    let savedAudits: PhantomNetRehydrateData['auditRecords'] = structuredClone(
      store.auditRecords
    );

    setPhantomNetRestTransportForTests({
      async commitMutationBundle(bundle: PhantomNetMutationBundle) {
        savedProofLoop = [
          ...(savedProofLoop ?? []),
          ...structuredClone(bundle.newProofLoopRecords),
        ];
        savedAudits = [
          ...(savedAudits ?? []),
          ...structuredClone(bundle.newAuditRecords),
        ];
      },
      async fetchCollections() {
        return {
          proofLoopVerifications: structuredClone(savedProofLoop),
          auditRecords: structuredClone(savedAudits),
        };
      },
    });

    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .set('X-Firebase-Id-Token', 'valid-admin-firebase-token')
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Operator-persisted PROOFLOOP test',
        request_id: 'REQ-PL-19-PERSIST',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.persisted_to_firestore).toBe(true);
    expect(savedProofLoop!.length).toBe(1);
    const inStoreRec = store.proofLoopRecords.find(
      (r) => r.verification_id === gwRes.body.proofloop_verification_id
    )!;
    expect(inStoreRec.persistence_scope).toBe('OPERATOR_FIRESTORE_REST');

    // Recover into a fresh server store -> succeeds and preserves chain
    const freshStore = new TrustFabricStore();
    createSecurityApiApp({ store: freshStore, seed: true });
    const recovered = await loadPhantomNetFromFirestoreRest(
      freshStore,
      'valid-admin-firebase-token'
    );
    expect(recovered.proofloop_chain_verified).toBe(true);
    expect(recovered.counts.proofloop_verifications).toBe(1);
    expect(freshStore.proofLoopRecords[0].verification_id).toBe(
      gwRes.body.proofloop_verification_id
    );

    // Tamper saved PROOFLOOP record -> recovery MUST fail closed with RecoveryIntegrityError
    savedProofLoop![0].resource_id = 'CORRUPTED_RESOURCE';
    const freshStore2 = new TrustFabricStore();
    createSecurityApiApp({ store: freshStore2, seed: true });
    await expect(
      loadPhantomNetFromFirestoreRest(freshStore2, 'valid-admin-firebase-token')
    ).rejects.toBeInstanceOf(RecoveryIntegrityError);
    expect(freshStore2.proofLoopRecords.length).toBe(0);
  });
});
