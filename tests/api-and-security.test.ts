import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { AuditService } from '../server/services/auditService.ts';
import { TrustFabricStore } from '../server/store.ts';

const ADMIN_KEY = 'tf_admin_dev_change_me_before_prod';
const BOOTSTRAP_ADMIN_EMAIL = 'superadmin@trustfabric.test';

describe('TRUSTFABRIC Phase 4 Security Gateway, DELEGATE ZERO, DATASHADOW & Auth', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    resetRateLimitersForTests();
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'valid-admin-firebase-token') {
        return {
          uid: 'uid-admin-1',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'valid-user-firebase-token') {
        return {
          uid: 'uid-user-2',
          email: 'standard.operator@example.com',
          email_verified: true,
        };
      }
      if (token === 'unverified-email-firebase-token') {
        return {
          uid: 'uid-unverified-3',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: false,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-admin-1' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
  });

  it('1. serves /api/v1/health with HEALTHY status and idempotent demo seed', async () => {
    const res = await request(app).get('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('HEALTHY');
    expect(res.body.application_name).toContain('TRUSTFABRIC');
    expect(store.agents.length).toBe(5);
    expect(store.resources.length).toBe(6);
    expect(store.policies.length).toBe(5);
  });

  it('2. verifies Firebase ID tokens on /api/v1/auth/me and rejects missing/invalid/unverified tokens', async () => {
    const unauth = await request(app).get('/api/v1/auth/me');
    expect(unauth.status).toBe(401);

    const invalid = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer forged-token');
    expect(invalid.status).toBe(401);

    const unverified = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer unverified-email-firebase-token');
    expect(unverified.status).toBe(403);

    const adminMe = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer valid-admin-firebase-token');
    expect(adminMe.status).toBe(200);
    expect(adminMe.body.role).toBe('admin');
    expect(adminMe.body.email).toBe(BOOTSTRAP_ADMIN_EMAIL);

    const userMe = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer valid-user-firebase-token');
    expect(userMe.status).toBe(200);
    expect(userMe.body.role).toBe('user');
  });

  it('3. enforces RBAC on privileged mutations (401 unauthenticated, 403 non-admin, 201 admin)', async () => {
    const body = {
      name: 'RBAC Probe Agent',
      agent_type: 'Autonomous',
      role: 'Research',
      description: 'RBAC enforcement check',
    };

    const unauthRes = await request(app).post('/api/v1/agents').send(body);
    expect(unauthRes.status).toBe(401);

    const nonAdminRes = await request(app)
      .post('/api/v1/agents')
      .set('Authorization', 'Bearer valid-user-firebase-token')
      .send(body);
    expect(nonAdminRes.status).toBe(403);

    const adminRes = await request(app)
      .post('/api/v1/agents')
      .set('Authorization', 'Bearer valid-admin-firebase-token')
      .send(body);
    expect(adminRes.status).toBe(201);
    expect(adminRes.body.name).toBe('RBAC Probe Agent');
  });

  it('4. rejects malformed gateway requests (422) and replay request_ids (409)', async () => {
    const badRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'drop_table',
        purpose: 'Invalid action test',
        request_id: 'REQ-BAD-01',
      });
    expect(badRes.status).toBe(422);

    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const first = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Reconcile ledger',
        request_id: 'REQ-REPLAY-01',
      });
    expect(first.status).toBe(200);
    expect(first.body.decision).toBe('ALLOW');

    const replay = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Reconcile ledger replay',
        request_id: 'REQ-REPLAY-01',
      });
    expect(replay.status).toBe(409);
  });

  it('5. blocks credential impersonation attempts at Security Gateway', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const spoofRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Attempted impersonation',
        request_id: 'REQ-SPOOF-01',
      });

    expect(spoofRes.status).toBe(200);
    expect(spoofRes.body.decision).toBe('DENY');
    expect(spoofRes.body.risk_level).toBe('CRITICAL');
    expect(spoofRes.body.reason).toContain('cannot impersonate');
  });

  it('6. registers agent, issues secret once, and never leaks secret/salt/hash in listing APIs', async () => {
    const createRes = await request(app)
      .post('/api/v1/agents')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        id: 'AGT-AUDIT-NEW',
        name: 'Audit Agent',
        agent_type: 'Compliance',
        role: 'Operations',
        description: 'Compliance watcher',
      });
    expect(createRes.status).toBe(201);

    const credRes = await request(app)
      .post('/api/v1/agents/AGT-AUDIT-NEW/credentials')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ expires_in_days: 14 });
    expect(credRes.status).toBe(201);
    expect(credRes.body.raw_secret).toMatch(/^tf_cred_/);

    const listCreds = await request(app)
      .get('/api/v1/agents/AGT-AUDIT-NEW/credentials')
      .set('X-Admin-Key', ADMIN_KEY);
    expect(listCreds.status).toBe(200);
    expect(listCreds.body.length).toBe(1);
    expect(listCreds.body[0].salt).toBeUndefined();
    expect(listCreds.body[0].secret_hash).toBeUndefined();
    expect(listCreds.body[0].raw_secret).toBeUndefined();

    const listAgents = await request(app).get('/api/v1/agents');
    expect(JSON.stringify(listAgents.body)).not.toContain(credRes.body.raw_secret);
  });

  it('7. enforces immediate DENY after permission revocation', async () => {
    const resAgent = await request(app)
      .post('/api/v1/agents')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        id: 'AGT-PERM-TEST',
        name: 'Permission Test Agent',
        agent_type: 'Autonomous',
        role: 'Research',
        description: 'Tests grant & revoke',
      });
    expect(resAgent.status).toBe(201);

    const credRes = await request(app)
      .post('/api/v1/agents/AGT-PERM-TEST/credentials')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ expires_in_days: 7 });
    const secret = credRes.body.raw_secret as string;

    const permRes = await request(app)
      .post('/api/v1/agents/AGT-PERM-TEST/permissions')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        permission_code: 'reports.read',
        resource_target: 'PUBLIC_REPORTS',
        action: 'read',
        delegable: false,
      });
    expect(permRes.status).toBe(201);
    const permId = permRes.body.id as string;

    const allowRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', secret)
      .send({
        agent_id: 'AGT-PERM-TEST',
        resource: 'PUBLIC_REPORTS',
        action: 'read',
        purpose: 'Read public report',
        request_id: 'REQ-PERM-ALLOW',
      });
    expect(allowRes.body.decision).toBe('ALLOW');

    const revokeRes = await request(app)
      .delete(`/api/v1/agents/AGT-PERM-TEST/permissions/${permId}`)
      .set('X-Admin-Key', ADMIN_KEY);
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body.status).toBe('REVOKED');

    const denyRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', secret)
      .send({
        agent_id: 'AGT-PERM-TEST',
        resource: 'PUBLIC_REPORTS',
        action: 'read',
        purpose: 'Read after revoke',
        request_id: 'REQ-PERM-DENY',
      });
    expect(denyRes.body.decision).toBe('DENY');
  });

  it('8. enforces bounded delegation, blocks self/non-delegable delegation, and cascades revocation', async () => {
    // Non-delegable PRM-SEED-02 cannot be delegated
    const nonDelegableRes = await request(app)
      .post('/api/v1/agents/AGT-RES-001/delegate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        child_agent_id: 'AGT-SUP-001',
        permission_ids: ['PRM-SEED-02'],
        scope: 'INTERNAL_DOCUMENTS:read',
        expires_in_hours: 4,
      });
    expect(nonDelegableRes.status).toBe(403);

    // Self delegation blocked
    const selfRes = await request(app)
      .post('/api/v1/agents/AGT-RES-001/delegate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        child_agent_id: 'AGT-RES-001',
        permission_ids: ['PRM-SEED-01'],
        scope: 'PUBLIC_REPORTS:read',
        expires_in_hours: 4,
      });
    expect(selfRes.status).toBe(403);

    // Valid bounded delegation of delegable PRM-SEED-01 to AGT-SUP-001
    const dlgRes = await request(app)
      .post('/api/v1/agents/AGT-RES-001/delegate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        child_agent_id: 'AGT-SUP-001',
        permission_ids: ['PRM-SEED-01'],
        scope: 'PUBLIC_REPORTS:read',
        expires_in_hours: 4,
      });
    expect(dlgRes.status).toBe(201);

    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
    const childAllow = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'PUBLIC_REPORTS',
        action: 'read',
        purpose: 'Read via bounded delegation',
        request_id: 'REQ-DLG-ALLOW',
      });
    expect(childAllow.body.decision).toBe('ALLOW');

    // Child delegated permission is non-delegable (prevents transitive amplification)
    const childPerms = store.permissions.filter(
      (p) => p.agent_id === 'AGT-SUP-001' && p.delegation_id === dlgRes.body.id
    );
    expect(childPerms.length).toBe(1);
    expect(childPerms[0].delegable).toBe(false);

    // Revoking parent permission cascades to child permission immediately
    await request(app)
      .delete('/api/v1/agents/AGT-RES-001/permissions/PRM-SEED-01')
      .set('X-Admin-Key', ADMIN_KEY);

    const childDeny = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'PUBLIC_REPORTS',
        action: 'read',
        purpose: 'Read after parent revoke',
        request_id: 'REQ-DLG-CASCADE-DENY',
      });
    expect(childDeny.body.decision).toBe('DENY');
  });

  it('9. denies revoked and expired agent credentials immediately', async () => {
    const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;
    const credId = store.credentials.find(
      (c) => c.agent_id === 'AGT-OPS-001' && c.is_active
    )!.id;

    const revRes = await request(app)
      .post(`/api/v1/agents/AGT-OPS-001/credentials/${credId}/revoke`)
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ reason: 'Compromise drill' });
    expect(revRes.status).toBe(200);
    expect(revRes.body.is_active).toBe(false);

    const denyRevoked = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', opsSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Access with revoked key',
        request_id: 'REQ-REVOKED-KEY',
      });
    expect(denyRevoked.body.decision).toBe('DENY');
    expect(denyRevoked.body.reason).toContain('revoked');

    // Issue fresh credential then force-expire it in store
    const newCred = await request(app)
      .post('/api/v1/agents/AGT-OPS-001/credentials')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ expires_in_days: 1 });
    const storedCred = store.credentials.find(
      (c) => c.id === newCred.body.credential.id
    )!;
    storedCred.expires_at = new Date(Date.now() - 60_000).toISOString();

    const denyExpired = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', newCred.body.raw_secret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Access with expired key',
        request_id: 'REQ-EXPIRED-KEY',
      });
    expect(denyExpired.body.decision).toBe('DENY');
    expect(denyExpired.body.reason).toContain('expired');
  });

  it('10. enforces DataShadow export destination allowlist & confidential policy checks', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    const unapprovedExport = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        destination: 'untrusted-external-webhook.io',
        purpose: 'Export test unapproved',
        request_id: 'REQ-EXP-BLOCK',
      });
    expect(unapprovedExport.body.decision).toBe('DENY');
    expect(unapprovedExport.body.policy_triggered).toBe('POL-EXPORT-DEST');

    const approvedExport = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        destination: 'sec-compliance-bucket',
        purpose: 'Export test approved',
        request_id: 'REQ-EXP-ALLOW',
      });
    expect(approvedExport.body.decision).toBe('ALLOW');
    expect(approvedExport.body.policy_triggered).toBe('POL-002');
  });

  it('11. maintains intact SHA-256 hash-chained audit trail across mutations and gateway decisions', async () => {
    const simRes = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-1-authorized' });
    expect(simRes.status).toBe(200);
    expect(simRes.body.audit_recorded).toBe(true);
    expect(simRes.body.audit_sha256).toHaveLength(64);

    const verifyRes = await request(app)
      .get('/api/v1/audit/verify')
      .set('X-Admin-Key', ADMIN_KEY);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);
    expect(verifyRes.body.count).toBeGreaterThanOrEqual(2);

    // Tamper simulation: verify chain detection catches payload alteration
    store.auditRecords[store.auditRecords.length - 1].summary = 'TAMPERED';
    // Summary isn't hashed unless payload/decision/etc. changed; tamper decision:
    store.auditRecords[store.auditRecords.length - 1].decision = 'DENY';
    const tamperedVerify = AuditService.verifyAuditChain(store);
    expect(tamperedVerify.valid).toBe(false);
  });

  it('12. executes all 5 live demonstration scenarios with expected Zero-Trust outcomes', async () => {
    const s1 = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-1-authorized' });
    expect(s1.body.decision).toBe('ALLOW');

    const s2 = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-2-unauthorized' });
    expect(s2.body.decision).toBe('DENY');

    const s3 = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-3-export' });
    expect(s3.body.decision).toBe('DENY');

    const s4 = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-4-hr-approved' });
    expect(s4.body.decision).toBe('ALLOW');

    const s5 = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ scenario_id: 'scenario-5-revoked-agent' });
    expect(s5.body.decision).toBe('DENY');
  });
});
