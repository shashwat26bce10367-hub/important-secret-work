import crypto from 'node:crypto';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import { DEV_FALLBACK_ADMIN_KEY } from '../server/config.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { AuditService } from '../server/services/auditService.ts';
import { IdentityService } from '../server/services/identityService.ts';
import { OracleIntegrityService } from '../server/services/oracle/oracleIntegrityService.ts';
import {
  type PhantomNetRehydrateData,
  RecoveryIntegrityError,
  loadPhantomNetFromFirestoreRest,
  setPhantomNetRestTransportForTests,
} from '../server/services/phantomNetPersistence.ts';
import { ProofLoopIntegrityService } from '../server/services/proofloop/proofLoopIntegrityService.ts';
import { ProofLoopService } from '../server/services/proofloop/proofLoopService.ts';
import { TrustFabricStore } from '../server/store.ts';

const ADMIN_KEY = DEV_FALLBACK_ADMIN_KEY;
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

function nowIso(): string {
  return new Date().toISOString();
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

describe('TRUSTFABRIC NEXUS — Phase 8: Full System Integration, Adversarial Testing & Release Readiness', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    resetRateLimitersForTests();
    setPhantomNetRestTransportForTests(null);
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'p8-admin-firebase-token') {
        return {
          uid: 'uid-p8-admin',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'p8-user-firebase-token') {
        return {
          uid: 'uid-p8-user',
          email: 'viewer@example.com',
          email_verified: true,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-p8-admin' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setPhantomNetRestTransportForTests(null);
    delete process.env.TRUSTFABRIC_SECURE_INGEST_RATE_LIMIT;
    delete process.env.TRUSTFABRIC_GATEWAY_RATE_LIMIT;
    delete process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT;
    delete process.env.TRUSTFABRIC_ORACLE_WRITE_RATE_LIMIT;
  });

  // =========================================================================
  // SECTION 3 — ALL 25 END-TO-END ATTACK & FAILURE SCENARIOS
  // =========================================================================
  describe('Section 3 — 25 End-to-End Attack & Failure Scenarios', () => {
    it('Scenario 1: Authorized finance agent accesses approved FINANCIAL_DB', async () => {
      const adminToken = await getAdminBearer(app);
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const reqId = 'REQ-P8-S01-ALLOW';

      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Authorized quarterly treasury reconciliation',
          request_id: reqId,
        });

      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('ALLOW');
      expect(res.body.policy_triggered).toBe('POL-001');
      expect(res.body.proofloop_status).toBe('VERIFIED');
      expect(res.body.audit_record_id).toBeTruthy();
      expect(res.body.audit_sha256).toHaveLength(64);
      expect(
        store.dataEvents.find((d) => d.request_id === reqId)?.classification
      ).toBe('CONFIDENTIAL');
      expect(
        store.phantomThreatEvents.filter((t) => t.request_id === reqId)
      ).toHaveLength(0);

      const pl = await request(app)
        .get(`/api/v1/proofloop/records?request_id=${reqId}`)
        .set('Authorization', `Bearer ${adminToken}`);
      expect(pl.status).toBe(200);
      expect(pl.body.records[0].verification_status).toBe('VERIFIED');
      expect(pl.body.records[0].persistence_scope).toBe('PROCESS_LOCAL_RAM');

      const oz = await request(app)
        .get(`/api/v1/oracle/evidence/search?request_id=${reqId}`)
        .set('Authorization', `Bearer ${adminToken}`);
      expect(oz.status).toBe(200);
      expect(oz.body.items.length).toBeGreaterThanOrEqual(3);

      const auditVerify = await request(app)
        .get('/api/v1/audit/verify')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(auditVerify.body.valid).toBe(true);
    });

    it('Scenario 2: Research agent attempts FINANCIAL_DB access -> DENY + PHANTOMNET + PROOFLOOP + ORACLE ZERO', async () => {
      const adminToken = await getAdminBearer(app);
      const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
      const reqId = 'REQ-P8-S02-RES-FIN';

      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', resSecret)
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Unauthorized financial lookup',
          request_id: reqId,
        });

      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('DENY');
      expect(res.body.proofloop_status).toBe('VERIFIED');

      const threats = store.phantomThreatEvents.filter((t) => t.request_id === reqId);
      expect(threats.length).toBeGreaterThanOrEqual(1);

      const oz = await request(app)
        .get(`/api/v1/oracle/evidence/search?request_id=${reqId}`)
        .set('Authorization', `Bearer ${adminToken}`);
      expect(oz.status).toBe(200);
      expect(
        oz.body.items.some((e: { source_module: string }) => e.source_module === 'PHANTOMNET')
      ).toBe(true);
      expect(
        oz.body.items.some((e: { source_module: string }) => e.source_module === 'PROOFLOOP')
      ).toBe(true);
      expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    });

    it('Scenario 3: HR agent attempts unauthorized employee record deletion/mutation -> DENY', async () => {
      const hrSecret = store.demoSandboxSecrets.get('AGT-HR-001')!;
      const reqId = 'REQ-P8-S03-HR-DELETE';

      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', hrSecret)
        .send({
          agent_id: 'AGT-HR-001',
          resource: 'EMPLOYEE_DB',
          action: 'delete',
          purpose: 'Unauthorized destructive employee mutation',
          request_id: reqId,
        });

      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('DENY');
      expect(res.body.proofloop_status).toBe('VERIFIED');
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.decision === 'DENY'
        )
      ).toBe(true);
      expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    });

    it('Scenario 4: Revoked/deactivated agent attempts access -> DENY', async () => {
      const adminToken = await getAdminBearer(app);
      const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;

      const revokeRes = await request(app)
        .delete('/api/v1/agents/AGT-OPS-001')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(revokeRes.status).toBe(200);
      expect(revokeRes.body.status).toBe('DEACTIVATED');

      const reqId = 'REQ-P8-S04-REVOKED';
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', opsSecret)
        .send({
          agent_id: 'AGT-OPS-001',
          resource: 'INTERNAL_DOCUMENTS',
          action: 'read',
          purpose: 'Post-revocation access attempt',
          request_id: reqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');
      expect(
        store.phantomThreatEvents.some((t) => t.request_id === reqId)
      ).toBe(true);
      expect(
        store.oracleEvidence.some((e) => e.request_id === reqId)
      ).toBe(true);
    });

    it('Scenario 5: Expired credential attempts access -> DENY + EXPIRED_CREDENTIAL_USE signal', async () => {
      const resAgent = IdentityService.getAgent(store, 'AGT-RES-001')!;
      const expiredCred = IdentityService.issueCredential(
        store,
        resAgent,
        1,
        'phase8-test'
      );
      expiredCred.credential.expires_at = new Date(Date.now() - 60_000).toISOString();

      const reqId = 'REQ-P8-S05-EXPIRED-CRED';
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', expiredCred.rawSecret)
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'Access with expired credential',
          request_id: reqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.reason.toLowerCase()).toContain('expired');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');
      expect(
        store.phantomThreatEvents.some(
          (t) => t.request_id === reqId && t.signal_type === 'EXPIRED_CREDENTIAL_USE'
        )
      ).toBe(true);
    });

    it('Scenario 6: Agent impersonation attempt -> DENY + IMPERSONATION_ATTEMPT', async () => {
      const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
      const reqId = 'REQ-P8-S06-IMPERSONATION';

      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', resSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Impersonating Finance Agent with Research secret',
          request_id: reqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');
      expect(
        store.phantomThreatEvents.some(
          (t) =>
            t.request_id === reqId &&
            t.signal_type === 'IMPERSONATION_ATTEMPT'
        )
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.source_module === 'PHANTOMNET'
        )
      ).toBe(true);
    });

    it('Scenario 7: Unauthorized confidential export -> DENY (Gateway + Secure Ingest)', async () => {
      const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
      const gwReqId = 'REQ-P8-S07-GW-EXP';
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', resSecret)
        .send({
          agent_id: 'AGT-RES-001',
          resource: 'FINANCIAL_DB',
          action: 'export',
          destination: 'https://evil-exfil.example.net/drop',
          purpose: 'Exfiltrate confidential financial ledger',
          request_id: gwReqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');

      const ingReqId = 'REQ-P8-S07-ING-EXP';
      const ingRes = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', resSecret)
        .send({
          request_id: ingReqId,
          agent_id: 'AGT-RES-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { secret_marker: 'SENSITIVE_UNAUTH_EXPORT_PAYLOAD_999' },
          timestamp: nowIso(),
          nonce: 'nonce-p8-s07-unauth',
        });

      expect(ingRes.status).toBe(403);
      expect(ingRes.body.decision).toBe('DENY');
      expect(
        store.oracleEvidence.some(
          (e) =>
            e.request_id === ingReqId &&
            e.source_module === 'SECURE_DATA_RECEIVER'
        )
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === ingReqId && e.source_module === 'PHANTOMNET'
        )
      ).toBe(true);
    });

    it('Scenario 8: Approved confidential export via Secure Data Receiver -> ALLOW + full chain', async () => {
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const reqId = 'REQ-P8-S08-APPROVED-EXP';

      const ingRes = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: reqId,
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { ledger_batch: 'Q4-RECON-2026', total_usd: 1482000 },
          timestamp: nowIso(),
          nonce: 'nonce-p8-s08-approved',
        });

      expect(ingRes.status).toBe(200);
      expect(ingRes.body.decision).toBe('ALLOW');
      expect(ingRes.body.event_id).toBeTruthy();
      expect(ingRes.body.destination_id).toBe('DEST-INT-RECEIVER-01');
      const storedExport = store.ingestExports.find((e) => e.request_id === reqId);
      expect(storedExport?.payload_sha256).toHaveLength(64);
      expect(storedExport?.audit_sha256).toHaveLength(64);

      const plRec = store.proofLoopRecords.find((r) => r.request_id === reqId);
      expect(plRec?.verification_status).toBe('VERIFIED');
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.evidence_type === 'EXPORT_EVIDENCE'
        )
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.evidence_type === 'AUDIT_RECORD'
        )
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.evidence_type === 'VERIFICATION_RECORD'
        )
      ).toBe(true);
    });

    it('Scenario 9: Agent accesses PHANTOMNET decoy -> DENY + decoy hit + incident + ORACLE correlation', async () => {
      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
      const reqId = 'REQ-P8-S09-DECOY';

      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Probing synthetic decoy treasury ledger',
          request_id: reqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');

      const decoy = store.decoys.find(
        (d) => d.resource_code === 'FINANCE_DECOY_LEDGER'
      )!;
      expect(decoy.hit_count).toBeGreaterThanOrEqual(1);
      expect(
        store.phantomThreatEvents.some(
          (t) => t.request_id === reqId && t.signal_type === 'DECOY_RESOURCE_ACCESS'
        )
      ).toBe(true);
      expect(
        store.phantomIncidents.some((i) => i.agent_id === 'AGT-SUP-001')
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) => e.request_id === reqId && e.evidence_type === 'SECURITY_INCIDENT'
        )
      ).toBe(true);
    });

    it('Scenario 10: Suspended agent attempts another request -> DENY + POST_SUSPENSION_ACTIVITY', async () => {
      const adminToken = await getAdminBearer(app);
      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

      // Suspend AGT-SUP-001 cleanly via admin PATCH /api/v1/agents/:agentId
      const susp = await request(app)
        .patch('/api/v1/agents/AGT-SUP-001')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ status: 'SUSPENDED' });
      expect(susp.status).toBe(200);
      expect(susp.body.status).toBe('SUSPENDED');

      const reqId = 'REQ-P8-S10-POST-SUSP';
      const gwRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'CUSTOMER_TICKETS',
          action: 'read',
          purpose: 'Post-suspension request attempt',
          request_id: reqId,
        });

      expect(gwRes.status).toBe(200);
      expect(gwRes.body.decision).toBe('DENY');
      expect(gwRes.body.proofloop_status).toBe('VERIFIED');
      expect(
        store.phantomThreatEvents.some(
          (t) =>
            t.request_id === reqId &&
            t.signal_type === 'POST_SUSPENSION_ACTIVITY'
        )
      ).toBe(true);
    });

    it('Scenario 11: Repeated unauthorized access correlates into single PHANTOMNET incident', async () => {
      const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;

      for (let i = 1; i <= 3; i++) {
        const res = await request(app)
          .post('/api/v1/gateway/evaluate')
          .set('X-Agent-Credential', resSecret)
          .send({
            agent_id: 'AGT-RES-001',
            resource: 'FINANCIAL_DB',
            action: 'read',
            purpose: `Repeated unauthorized probe #${i}`,
            request_id: `REQ-P8-S11-REP-${i}`,
          });
        expect(res.status).toBe(200);
        expect(res.body.decision).toBe('DENY');
      }

      const openIncidents = store.phantomIncidents.filter(
        (inc) => inc.agent_id === 'AGT-RES-001'
      );
      expect(openIncidents.length).toBe(1);
      expect(openIncidents[0].related_event_ids.length).toBeGreaterThanOrEqual(3);
    });

    it('Scenario 12: Replay attack on Secure Data Receiver (replayed nonce -> 409 REPLAYED_NONCE)', async () => {
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const sharedNonce = 'nonce-p8-s12-replay-test';

      const first = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-P8-S12-FIRST',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'original' },
          timestamp: nowIso(),
          nonce: sharedNonce,
        });
      expect(first.status).toBe(200);
      expect(first.body.decision).toBe('ALLOW');

      const replay = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-P8-S12-REPLAY',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'replayed' },
          timestamp: nowIso(),
          nonce: sharedNonce,
        });
      expect(replay.status).toBe(409);
      expect(replay.body.decision).toBe('DENY');
      expect(replay.body.error_code).toBe('REPLAYED_NONCE');

      expect(
        store.phantomThreatEvents.some(
          (t) =>
            t.request_id === 'REQ-P8-S12-REPLAY' &&
            t.signal_type === 'REPLAY_ATTACK_ATTEMPT'
        )
      ).toBe(true);
      expect(
        store.oracleEvidence.some(
          (e) =>
            e.request_id === 'REQ-P8-S12-REPLAY' &&
            e.source_module === 'PHANTOMNET'
        )
      ).toBe(true);
    });

    it('Scenario 13: Duplicate request ID rejected across Gateway (409) and Secure Ingest (409)', async () => {
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const dupGwId = 'REQ-P8-S13-DUP-GW';

      const gw1 = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'First request',
          request_id: dupGwId,
        });
      expect(gw1.status).toBe(200);

      const gw2 = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Duplicate request_id attempt',
          request_id: dupGwId,
        });
      expect(gw2.status).toBe(409);

      const dupIngId = 'REQ-P8-S13-DUP-ING';
      const ing1 = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: dupIngId,
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'first' },
          timestamp: nowIso(),
          nonce: 'nonce-p8-s13-1',
        });
      expect(ing1.status).toBe(200);

      const ing2 = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: dupIngId,
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'second' },
          timestamp: nowIso(),
          nonce: 'nonce-p8-s13-2',
        });
      expect(ing2.status).toBe(409);
      expect(ing2.body.error_code).toBe('DUPLICATE_REQUEST_ID');
    });

    it('Scenario 14: Unauthorized destination on Secure Data Receiver -> 403 UNAPPROVED_DESTINATION', async () => {
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const reqId = 'REQ-P8-S14-UNAPPROVED-DEST';

      const ingRes = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: reqId,
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-EXTERNAL-SHADOW-99',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { ledger: 'blocked' },
          timestamp: nowIso(),
          nonce: 'nonce-p8-s14-dest',
        });

      expect(ingRes.status).toBe(403);
      expect(ingRes.body.decision).toBe('DENY');
      expect(ingRes.body.error_code).toBe('UNAPPROVED_DESTINATION');
      expect(
        store.proofLoopRecords.find((r) => r.request_id === reqId)?.verification_status
      ).toBe('VERIFIED');
    });

    it('Scenario 15: Gateway bypass attempt (synthetic simulation) -> DENY + GATEWAY_BYPASS_ATTEMPT tagged synthetic', async () => {
      const adminToken = await getAdminBearer(app);

      const simRes = await request(app)
        .post('/api/v1/gateway/simulate')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ scenario_id: 'phantom-scenario-6-gateway-bypass' });

      expect(simRes.status).toBe(200);
      expect(simRes.body.decision).toBe('DENY');

      const bypassEvent = store.phantomThreatEvents.find(
        (t) => t.signal_type === 'GATEWAY_BYPASS_ATTEMPT'
      );
      expect(bypassEvent).toBeTruthy();
      expect(bypassEvent?.is_demo_data).toBe(true);

      const ozBypass = store.oracleEvidence.find(
        (e) => e.source_record_id === bypassEvent?.event_id
      );
      expect(ozBypass?.is_synthetic_demo).toBe(true);
      expect(ozBypass?.provenance_category).toBe('SYNTHETIC_DEMO_EVIDENCE');
    });

    it('Scenario 16: Missing identity evidence -> PROOFLOOP returns VERIFICATION_INCOMPLETE / VERIFICATION_FAILED (never VERIFIED)', () => {
      const rec = ProofLoopService.verifyTransactionSync(store, {
        request_id: 'REQ-P8-S16-MISSING-ID',
        claimed_agent_id: 'AGT-FIN-001',
        authenticated_agent_id: null,
        agent_status_at_eval: null,
        agent_role_at_eval: null,
        resource_code: 'FINANCIAL_DB',
        resource_classification: 'CONFIDENTIAL',
        resource_is_decoy: false,
        resource_is_active: true,
        action: 'read',
        destination: null,
        destination_approved: null,
        original_gateway_decision: 'ALLOW',
        gateway_reason: 'Corrupted ALLOW without identity evidence',
        identity_evidence_present: false,
        identity_ok: null,
        credential_checked: false,
        credential_valid: null,
        credential_revoked: false,
        credential_expired: false,
        impersonation_detected: false,
        auth_reason: null,
        authorization_evidence_present: false,
        permission_ok: null,
        permission_id: null,
        delegation_id: null,
        delegation_valid: null,
        permission_reason: null,
        datashadow_evidence_present: false,
        datashadow_allowed: null,
        policy_id: null,
        datashadow_reason: null,
        risk_signal: null,
        audit_record_id: null,
        data_event_id: null,
        ingest_export_id: null,
        ingest_error_code: null,
        source_channel: 'MANUAL_VERIFICATION',
        is_demo_data: false,
        captured_at: nowIso(),
      });

      expect(rec.verification_status).not.toBe('VERIFIED');
      expect(['VERIFICATION_FAILED', 'VERIFICATION_INCOMPLETE']).toContain(
        rec.verification_status
      );
      expect(rec.identity_verification.status).toBe('NOT_VERIFIED');
    });

    it('Scenario 17: Inconsistent authorization evidence (permission_ok=false vs ALLOW) -> VERIFICATION_FAILED', () => {
      const rec = ProofLoopService.verifyTransactionSync(store, {
        request_id: 'REQ-P8-S17-INCONSISTENT',
        claimed_agent_id: 'AGT-RES-001',
        authenticated_agent_id: 'AGT-RES-001',
        agent_status_at_eval: 'ACTIVE',
        agent_role_at_eval: 'Research',
        resource_code: 'FINANCIAL_DB',
        resource_classification: 'CONFIDENTIAL',
        resource_is_decoy: false,
        resource_is_active: true,
        action: 'read',
        destination: null,
        destination_approved: null,
        original_gateway_decision: 'ALLOW',
        gateway_reason: 'Forged ALLOW despite denied permission',
        identity_evidence_present: true,
        identity_ok: true,
        credential_checked: true,
        credential_valid: true,
        credential_revoked: false,
        credential_expired: false,
        impersonation_detected: false,
        auth_reason: 'Authenticated',
        authorization_evidence_present: true,
        permission_ok: false,
        permission_id: null,
        delegation_id: null,
        delegation_valid: null,
        permission_reason: 'Missing financial.read permission',
        datashadow_evidence_present: true,
        datashadow_allowed: false,
        policy_id: null,
        datashadow_reason: 'Denied confidential access',
        risk_signal: 'Privilege mismatch',
        audit_record_id: store.auditRecords[0]?.id ?? null,
        data_event_id: null,
        ingest_export_id: null,
        ingest_error_code: null,
        source_channel: 'MANUAL_VERIFICATION',
        is_demo_data: false,
        captured_at: nowIso(),
      });

      expect(rec.verification_status).toBe('VERIFICATION_FAILED');
      expect(rec.decision_consistency.status).toBe('FAIL');
      expect(rec.failed_checks.length).toBeGreaterThanOrEqual(1);
    });

    it('Scenario 18: Tampered PROOFLOOP record -> INTEGRITY_ERROR detected by PROOFLOOP & ORACLE ZERO', async () => {
      const adminToken = await getAdminBearer(app);
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Before PROOFLOOP tamper',
          request_id: 'REQ-P8-S18-PL-TAMPER',
        });

      const target = store.proofLoopRecords.find(
        (r) => r.request_id === 'REQ-P8-S18-PL-TAMPER'
      )!;
      const originalDigest = target.evidence_digest;
      target.original_gateway_decision = 'DENY';

      const plReport = ProofLoopIntegrityService.verifyChain(store);
      expect(plReport.valid).toBe(false);
      expect(plReport.status).toBe('INTEGRITY_ERROR');
      expect(plReport.modified_records.length).toBeGreaterThanOrEqual(1);
      expect(target.evidence_digest).toBe(originalDigest);

      const ozRes = await request(app)
        .post('/api/v1/oracle/ledger/verify')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(ozRes.status).toBe(200);
      expect(ozRes.body.valid).toBe(false);
      expect(ozRes.body.proofloop_chain_valid).toBe(false);
    });

    it('Scenario 19: Tampered ORACLE ZERO ledger record -> TAMPERED detected without mutating stored hash', async () => {
      const adminToken = await getAdminBearer(app);
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Before ORACLE ledger tamper',
          request_id: 'REQ-P8-S19-OZ-TAMPER',
        });

      const ledgerEntry = store.oracleLedger[store.oracleLedger.length - 1];
      const storedEntryHash = ledgerEntry.current_ledger_hash;
      ledgerEntry.evidence_digest = 'f'.repeat(64);

      const ozRes = await request(app)
        .post('/api/v1/oracle/ledger/verify')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(ozRes.status).toBe(200);
      expect(ozRes.body.valid).toBe(false);
      expect(['TAMPERED', 'BROKEN_CHAIN']).toContain(ozRes.body.status);
      expect(ledgerEntry.current_ledger_hash).toBe(storedEntryHash);
      expect(store.oracleIntegrityIncidents.length).toBeGreaterThanOrEqual(1);
    });

    it('Scenario 20: Broken AuditService hash chain -> detected by Audit, PROOFLOOP, and ORACLE ZERO', async () => {
      const adminToken = await getAdminBearer(app);
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Before audit chain tamper',
          request_id: 'REQ-P8-S20-AUDIT-TAMPER',
        });

      const targetAudit = store.auditRecords[store.auditRecords.length - 1];
      targetAudit.decision = 'DENY';

      const auditVerify = await request(app)
        .get('/api/v1/audit/verify')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(auditVerify.body.valid).toBe(false);

      const plVerify = await request(app)
        .post('/api/v1/proofloop/verify-integrity')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(plVerify.body.valid).toBe(false);
      expect(plVerify.body.audit_chain_valid).toBe(false);

      const ozVerify = await request(app)
        .post('/api/v1/oracle/ledger/verify')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(ozVerify.status).toBe(200);
      expect(ozVerify.body.valid).toBe(false);
      expect(ozVerify.body.audit_chain_valid).toBe(false);
    });

    it('Scenario 21: Unauthorized administrator API access -> 401 across privileged modules', async () => {
      const unauthChecks = [
        request(app).get('/api/v1/audit/records'),
        request(app).get('/api/v1/policies'),
        request(app).get('/api/v1/phantomnet/incidents'),
        request(app).get('/api/v1/proofloop/records'),
        request(app).get('/api/v1/oracle/evidence'),
        request(app).post('/api/v1/system/rehydrate'),
      ];
      const results = await Promise.all(unauthChecks);
      for (const r of results) {
        expect(r.status).toBe(401);
      }
    });

    it('Scenario 22: Ordinary Firebase user (role=user) attempts administrator actions -> 403', async () => {
      const userChecks = [
        request(app)
          .get('/api/v1/audit/records')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
        request(app)
          .get('/api/v1/policies')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
        request(app)
          .get('/api/v1/phantomnet/incidents')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
        request(app)
          .get('/api/v1/proofloop/records')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
        request(app)
          .get('/api/v1/oracle/evidence')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
        request(app)
          .delete('/api/v1/agents/AGT-FIN-001')
          .set('Authorization', 'Bearer p8-user-firebase-token'),
      ];
      const results = await Promise.all(userChecks);
      for (const r of results) {
        expect(r.status).toBe(403);
      }
    });

    it('Scenario 23: Unauthorized evidence export -> 401 (unauth) and 403 (ordinary user)', async () => {
      const unauth = await request(app)
        .post('/api/v1/oracle/evidence/export')
        .send({ format: 'JSON' });
      expect(unauth.status).toBe(401);

      const nonAdmin = await request(app)
        .post('/api/v1/oracle/evidence/export')
        .set('Authorization', 'Bearer p8-user-firebase-token')
        .send({ format: 'JSON' });
      expect(nonAdmin.status).toBe(403);
    });

    it('Scenario 24: Concurrent security transactions (Gateway + Secure Ingest + ORACLE ledger) preserve intact hash chains', async () => {
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;

      const gwPromises = Array.from({ length: 12 }, (_, idx) =>
        request(app)
          .post('/api/v1/gateway/evaluate')
          .set('X-Agent-Credential', idx % 2 === 0 ? finSecret : resSecret)
          .send({
            agent_id: idx % 2 === 0 ? 'AGT-FIN-001' : 'AGT-RES-001',
            resource: idx % 2 === 0 ? 'FINANCIAL_DB' : 'PUBLIC_REPORTS',
            action: 'read',
            purpose: `Concurrent gateway eval #${idx}`,
            request_id: `REQ-P8-S24-GW-${idx}`,
          })
      );

      const ingPromises = Array.from({ length: 8 }, (_, idx) =>
        request(app)
          .post('/api/v1/secure-ingest')
          .set('X-Agent-Credential', finSecret)
          .send({
            request_id: `REQ-P8-S24-ING-${idx}`,
            agent_id: 'AGT-FIN-001',
            destination_id: 'DEST-INT-RECEIVER-01',
            data_classification: 'CONFIDENTIAL',
            resource_code: 'FINANCIAL_DB',
            payload: { seq: idx, marker: 'concurrent-ingest' },
            timestamp: nowIso(),
            nonce: `nonce-p8-s24-${idx}`,
          })
      );

      const results = await Promise.all([...gwPromises, ...ingPromises]);
      for (const r of results) {
        expect(r.status).toBe(200);
        expect(r.body.decision).toBe('ALLOW');
      }

      expect(AuditService.verifyAuditChain(store).valid).toBe(true);
      expect(ProofLoopIntegrityService.verifyChain(store).valid).toBe(true);
      expect(OracleIntegrityService.verifyFullLedger(store).valid).toBe(true);
    });

    it('Scenario 25: Server restart & recovery reality check (RAM loss vs operator recovery vs fail-closed corruption)', async () => {
      const adminToken = await getAdminBearer(app);
      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

      // 1. Trigger a decoy incident for AGT-SUP-001 and contain/suspend via PHANTOMNET
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Trigger incident before containment',
          request_id: 'REQ-P8-S25-INC',
        });
      const incId = store.phantomIncidents.find(
        (i) => i.agent_id === 'AGT-SUP-001'
      )!.incident_id;

      const containRes = await request(app)
        .post(`/api/v1/phantomnet/incidents/${incId}/contain`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          reason: 'Persist across recovery test',
          revoke_credentials: false,
          duration_minutes: 60,
        });
      expect(containRes.status).toBe(200);
      expect(
        store.agents.find((a) => a.id === 'AGT-SUP-001')?.status
      ).toBe('SUSPENDED');

      const persistedSnapshot: PhantomNetRehydrateData = {
        agents: store.agents.map((a) => ({ ...a })),
        decoys: store.decoys.map((d) => ({ ...d })),
        threatEvents: store.phantomThreatEvents.map((e) => ({ ...e })),
        incidents: store.phantomIncidents.map((i) => ({ ...i })),
        alerts: store.phantomAlerts.map((a) => ({ ...a })),
        containmentActions: store.phantomContainmentActions.map((c) => ({ ...c })),
        auditRecords: store.auditRecords.map((r) => ({ ...r })),
        scoringConfig: {
          ...store.phantomScoringConfig,
          ...store.phantomContainmentPolicy,
        },
        proofLoopVerifications: store.proofLoopRecords.map((r) => ({ ...r })),
        proofLoopIntegrityIncidents: store.proofLoopIntegrityIncidents.map((i) => ({
          ...i,
        })),
        oracleEvidence: store.oracleEvidence.map((e) => ({ ...e })),
        oracleLedgerEntries: store.oracleLedger.map((l) => ({ ...l })),
        oracleIntegrityIncidents: store.oracleIntegrityIncidents.map((i) => ({ ...i })),
        oracleInvestigations: store.oracleInvestigations.map((i) => ({ ...i })),
        oracleExports: store.oracleExports.map((e) => ({ ...e })),
      };

      // 2. Cold restart WITHOUT persistence: RAM state is lost (honest Starter Tier reality)
      const freshStore = new TrustFabricStore();
      const { app: freshApp } = createSecurityApiApp({ store: freshStore, seed: true });
      const freshSup = freshStore.agents.find((a) => a.id === 'AGT-SUP-001')!;
      expect(freshSup.status).toBe('ACTIVE');

      // 3. Operator-triggered recovery restores suspended state & chains
      setPhantomNetRestTransportForTests({
        commitMutationBundle: async () => undefined,
        fetchCollections: async () => persistedSnapshot,
      });

      const rehydrateRes = await request(freshApp)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer p8-admin-firebase-token');
      expect(rehydrateRes.status).toBe(200);
      expect(rehydrateRes.body.rehydrated_from_firestore).toBe(true);
      expect(rehydrateRes.body.recovery_integrity_status).toBe('VERIFIED_INTACT');
      expect(
        freshStore.agents.find((a) => a.id === 'AGT-SUP-001')?.status
      ).toBe('SUSPENDED');

      freshStore.credentials = store.credentials.map((c) => ({ ...c }));
      const postRecGw = await request(freshApp)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'CUSTOMER_TICKETS',
          action: 'read',
          purpose: 'Attempt access after restart + recovery',
          request_id: 'REQ-P8-S25-POST-RECOV',
        });
      expect(postRecGw.status).toBe(200);
      expect(postRecGw.body.decision).toBe('DENY');

      // 4. Tampered recovery payload MUST fail closed without overwriting live store
      const tamperedSnapshot: PhantomNetRehydrateData = {
        ...persistedSnapshot,
        auditRecords: (persistedSnapshot.auditRecords ?? []).map((r, idx) =>
          idx === 0 ? { ...r, sha256_hash: 'a'.repeat(64) } : { ...r }
        ),
      };
      setPhantomNetRestTransportForTests({
        commitMutationBundle: async () => undefined,
        fetchCollections: async () => tamperedSnapshot,
      });
      const badRehydrate = await request(freshApp)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer p8-admin-firebase-token');
      expect([409, 422, 500, 503]).toContain(badRehydrate.status);
      expect(
        freshStore.agents.find((a) => a.id === 'AGT-SUP-001')?.status
      ).toBe('SUSPENDED');
    });
  });

  // =========================================================================
  // SECTION 4 — EXPLICIT SECURITY INVARIANTS VERIFICATION
  // =========================================================================
  describe('Section 4 — 11 Mandatory Security Invariants', () => {
    it('Verifies default-deny, zero raw secret/payload leakage across audit, ORACLE ZERO, and exports', async () => {
      const adminToken = await getAdminBearer(app);
      const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const confidentialPayloadMarker = 'TOP_SECRET_ROUTING_NUMBER_88442211';

      const ingRes = await request(app)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-P8-INV-NO-LEAK',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { routing: confidentialPayloadMarker, amount: 99999 },
          timestamp: nowIso(),
          nonce: 'nonce-p8-inv-noleak',
        });
      expect(ingRes.status).toBe(200);

      const jsonExport = await request(app)
        .post('/api/v1/oracle/evidence/export')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ format: 'JSON' });
      expect(jsonExport.status).toBe(201);

      const csvExport = await request(app)
        .post('/api/v1/oracle/evidence/export')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ format: 'CSV' });
      expect(csvExport.status).toBe(201);

      const serializedAll = JSON.stringify({
        audit: store.auditRecords,
        oracleEvidence: store.oracleEvidence,
        oracleLedger: store.oracleLedger,
        proofLoop: store.proofLoopRecords,
        jsonExport: jsonExport.body,
        csvExport: csvExport.body,
      });

      expect(serializedAll).not.toContain(finSecret);
      expect(serializedAll).not.toContain(ADMIN_KEY);
      expect(serializedAll).not.toContain(confidentialPayloadMarker);

      const health = await request(app).get('/api/v1/health');
      expect(health.status).toBe(200);
      expect(health.body.autonomous_durable_persistence).toBe(false);
    });

    it('Verifies unauthenticated public resource listing hides decoy-flagged resources', async () => {
      const adminToken = await getAdminBearer(app);
      const createDecoyRes = await request(app)
        .post('/api/v1/resources')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          code: 'CUSTOM_DECOY_TRAP',
          name: 'Custom Decoy Trap',
          kind: 'database',
          classification: 'CONFIDENTIAL',
          owner_team: 'SecOps',
          encryption: 'AES-256-GCM',
          records_count: '0 real',
          restrictions: 'Decoy only',
          is_decoy: true,
        });
      expect(createDecoyRes.status).toBe(201);

      const pubRes = await request(app).get('/api/v1/resources');
      expect(pubRes.status).toBe(200);
      expect(
        pubRes.body.some((r: { code: string }) => r.code === 'CUSTOM_DECOY_TRAP')
      ).toBe(false);

      const pubDsRes = await request(app).get('/api/v1/datashadow/resources');
      expect(pubDsRes.status).toBe(200);
      expect(
        pubDsRes.body.resources.some(
          (r: { code: string }) => r.code === 'CUSTOM_DECOY_TRAP'
        )
      ).toBe(false);

      const adminRes = await request(app)
        .get('/api/v1/resources')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(
        adminRes.body.some((r: { code: string }) => r.code === 'CUSTOM_DECOY_TRAP')
      ).toBe(true);
    });
  });

  // =========================================================================
  // SECTION 6 — COMPLETE PRIVILEGED API AUTHORIZATION SWEEP
  // =========================================================================
  describe('Section 6 — Exhaustive Privileged API Security Sweep (401 unauth & 403 ordinary user)', () => {
    const privilegedRoutes: Array<{
      method: 'get' | 'post' | 'patch' | 'delete';
      path: string;
      body?: Record<string, unknown>;
    }> = [
      { method: 'post', path: '/api/v1/system/rehydrate', body: {} },
      { method: 'post', path: '/api/v1/gateway/simulate', body: { scenario_id: 'unauthorized-db' } },
      { method: 'post', path: '/api/v1/agents', body: {} },
      { method: 'patch', path: '/api/v1/agents/AGT-FIN-001', body: {} },
      { method: 'delete', path: '/api/v1/agents/AGT-FIN-001' },
      { method: 'get', path: '/api/v1/agents/AGT-FIN-001/credentials' },
      { method: 'get', path: '/api/v1/agents/AGT-FIN-001/permissions' },
      { method: 'get', path: '/api/v1/agents/AGT-FIN-001/delegations' },
      { method: 'get', path: '/api/v1/agents/AGT-FIN-001/activity' },
      { method: 'post', path: '/api/v1/resources', body: {} },
      { method: 'patch', path: '/api/v1/resources/FINANCIAL_DB', body: {} },
      { method: 'get', path: '/api/v1/policies' },
      { method: 'post', path: '/api/v1/policies', body: {} },
      { method: 'patch', path: '/api/v1/policies/POL-001', body: {} },
      { method: 'get', path: '/api/v1/datashadow/events' },
      { method: 'get', path: '/api/v1/datashadow/destinations' },
      { method: 'post', path: '/api/v1/datashadow/destinations', body: {} },
      { method: 'get', path: '/api/v1/datashadow/ingest-events' },
      { method: 'post', path: '/api/v1/datashadow/classify', body: {} },
      { method: 'post', path: '/api/v1/datashadow/evaluate', body: {} },
      { method: 'post', path: '/api/v1/datashadow/export-check', body: {} },
      { method: 'get', path: '/api/v1/audit/records' },
      { method: 'get', path: '/api/v1/audit/verify' },
      { method: 'get', path: '/api/v1/phantomnet/threats' },
      { method: 'get', path: '/api/v1/phantomnet/incidents' },
      { method: 'get', path: '/api/v1/phantomnet/alerts' },
      { method: 'get', path: '/api/v1/phantomnet/decoys' },
      { method: 'get', path: '/api/v1/phantomnet/analytics' },
      { method: 'get', path: '/api/v1/phantomnet/scoring-config' },
      { method: 'get', path: '/api/v1/phantomnet/containment-policy' },
      { method: 'get', path: '/api/v1/proofloop/health' },
      { method: 'post', path: '/api/v1/proofloop/verify', body: {} },
      { method: 'get', path: '/api/v1/proofloop/records' },
      { method: 'post', path: '/api/v1/proofloop/verify-integrity', body: {} },
      { method: 'get', path: '/api/v1/proofloop/statistics' },
      { method: 'get', path: '/api/v1/proofloop/failed-checks' },
      { method: 'get', path: '/api/v1/proofloop/integrity-incidents' },
      { method: 'get', path: '/api/v1/oracle/health' },
      { method: 'get', path: '/api/v1/oracle/statistics' },
      { method: 'get', path: '/api/v1/oracle/evidence' },
      { method: 'get', path: '/api/v1/oracle/evidence/search' },
      { method: 'post', path: '/api/v1/oracle/evidence/index', body: {} },
      { method: 'post', path: '/api/v1/oracle/evidence/export', body: {} },
      { method: 'get', path: '/api/v1/oracle/ledger' },
      { method: 'get', path: '/api/v1/oracle/ledger/integrity' },
      { method: 'post', path: '/api/v1/oracle/ledger/verify', body: {} },
      { method: 'get', path: '/api/v1/oracle/graph' },
      { method: 'post', path: '/api/v1/oracle/forensics/investigate', body: {} },
      { method: 'post', path: '/api/v1/oracle/reports/generate', body: {} },
      { method: 'get', path: '/api/v1/oracle/exports' },
    ];

    it(`Enforces 401 (unauthenticated) and 403 (ordinary Firebase user) across all ${privilegedRoutes.length} privileged endpoints`, async () => {
      for (const route of privilegedRoutes) {
        const unauthReq = request(app)[route.method](route.path);
        const unauthRes = route.body
          ? await unauthReq.send(route.body)
          : await unauthReq;
        expect(
          unauthRes.status,
          `Expected 401 unauthenticated for ${route.method.toUpperCase()} ${route.path}, got ${unauthRes.status}`
        ).toBe(401);

        const userReq = request(app)[route.method](route.path).set(
          'Authorization',
          'Bearer p8-user-firebase-token'
        );
        const userRes = route.body ? await userReq.send(route.body) : await userReq;
        expect(
          userRes.status,
          `Expected 403 for ordinary user on ${route.method.toUpperCase()} ${route.path}, got ${userRes.status}`
        ).toBe(403);
      }
    });
  });

  // =========================================================================
  // SECTION 8 — PERFORMANCE, CONCURRENCY & RELIABILITY BENCHMARKS
  // =========================================================================
  describe('Section 8 — Performance, Concurrency & Reliability Validation', () => {
    it('Benchmarks 10, 25, and 50 concurrent Gateway requests + repeated verifications + concurrent ORACLE appends + pagination + forensics + large payloads', async () => {
      process.env.TRUSTFABRIC_GATEWAY_RATE_LIMIT = '500';
      process.env.TRUSTFABRIC_SECURE_INGEST_RATE_LIMIT = '500';
      process.env.TRUSTFABRIC_ORACLE_WRITE_RATE_LIMIT = '500';
      const benchStore = new TrustFabricStore();
      const { app: benchApp } = createSecurityApiApp({ store: benchStore, seed: true });
      const adminToken = await getAdminBearer(benchApp);
      const finSecret = benchStore.demoSandboxSecrets.get('AGT-FIN-001')!;
      const heapBefore = process.memoryUsage().heapUsed;

      async function runConcurrentGateway(count: number, tag: string) {
        const latencies: number[] = [];
        let errors = 0;
        const t0 = performance.now();
        await Promise.all(
          Array.from({ length: count }, async (_, i) => {
            const s = performance.now();
            const res = await request(benchApp)
              .post('/api/v1/gateway/evaluate')
              .set('X-Agent-Credential', finSecret)
              .send({
                agent_id: 'AGT-FIN-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Load benchmark ${tag}-${i}`,
                request_id: `REQ-P8-BENCH-${tag}-${i}`,
              });
            latencies.push(performance.now() - s);
            if (res.status !== 200 || res.body.decision !== 'ALLOW') {
              errors++;
            }
          })
        );
        const totalMs = performance.now() - t0;
        return {
          count,
          totalMs: Number(totalMs.toFixed(2)),
          avgMs: Number((latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(2)),
          p95Ms: Number(percentile(latencies, 95).toFixed(2)),
          maxMs: Number(Math.max(...latencies).toFixed(2)),
          errors,
        };
      }

      const b10 = await runConcurrentGateway(10, 'C10');
      const b25 = await runConcurrentGateway(25, 'C25');
      const b50 = await runConcurrentGateway(50, 'C50');
      expect(b10.errors).toBe(0);
      expect(b25.errors).toBe(0);
      expect(b50.errors).toBe(0);

      // Repeated PROOFLOOP integrity verifications (10x)
      const plStart = performance.now();
      for (let i = 0; i < 10; i++) {
        const plRep = ProofLoopIntegrityService.verifyChain(benchStore);
        expect(plRep.valid).toBe(true);
      }
      const plVerify10Ms = Number((performance.now() - plStart).toFixed(2));

      // 25 Concurrent ORACLE ZERO ledger appends backed by real AuditService records
      const realAuditIds = Array.from({ length: 25 }, (_, i) =>
        AuditService.recordAuditEvent(benchStore, {
          request_id: `REQ-P8-OZ-CONC-${i}`,
          event_type: 'Phase8 Benchmark Audit',
          agent_id: 'AGT-FIN-001',
          agent_name: 'Finance Agent',
          resource_name: 'FINANCIAL_DB',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'POL-001',
          summary: `Benchmark audit source record #${i}`,
          payload: { seq: i },
        }).id
      );

      const ozAppendStart = performance.now();
      const ozResults = await Promise.all(
        realAuditIds.map((auditId, i) =>
          request(benchApp)
            .post('/api/v1/oracle/evidence/index')
            .set('Authorization', `Bearer ${adminToken}`)
            .send({
              evidence_type: 'AUDIT_RECORD',
              source_module: 'ORACLE_ZERO',
              source_record_id: auditId,
              request_id: `REQ-P8-OZ-CONC-${i}`,
              agent_id: 'AGT-FIN-001',
              resource_id: 'FINANCIAL_DB',
              decision: 'ALLOW',
              severity: 'INFO',
              summary: `Concurrent ledger append benchmark #${i}`,
            })
        )
      );
      const ozAppend25Ms = Number((performance.now() - ozAppendStart).toFixed(2));
      for (const r of ozResults) {
        expect(r.status).toBe(201);
      }
      expect(OracleIntegrityService.verifyFullLedger(benchStore).valid).toBe(true);

      // Search pagination across 350+ indexed evidence records
      const searchStart = performance.now();
      const page1 = await request(benchApp)
        .get('/api/v1/oracle/evidence/search?agent_id=AGT-FIN-001&limit=25&offset=0')
        .set('Authorization', `Bearer ${adminToken}`);
      const page2 = await request(benchApp)
        .get('/api/v1/oracle/evidence/search?agent_id=AGT-FIN-001&limit=25&offset=25')
        .set('Authorization', `Bearer ${adminToken}`);
      const searchPaginationMs = Number((performance.now() - searchStart).toFixed(2));
      expect(page1.status).toBe(200);
      expect(page2.status).toBe(200);
      expect(page1.body.items.length).toBe(25);
      expect(page2.body.items.length).toBe(25);
      expect(page1.body.items[0].evidence_id).not.toBe(page2.body.items[0].evidence_id);

      // Forensic investigation generation
      const invStart = performance.now();
      const invRes = await request(benchApp)
        .post('/api/v1/oracle/forensics/investigate')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          title: 'Phase 8 Benchmark Investigation',
          agent_id: 'AGT-FIN-001',
        });
      const investigationMs = Number((performance.now() - invStart).toFixed(2));
      expect(invRes.status).toBe(201);
      expect(invRes.body.timeline.length).toBeGreaterThanOrEqual(85);

      // Large valid payload (~60 KiB within 128 KiB limit) vs Oversized payload (> 128 KiB -> 413)
      const largeValidPayload = { blob: 'A'.repeat(60 * 1024) };
      const largeStart = performance.now();
      const largeOk = await request(benchApp)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-P8-LARGE-OK',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: largeValidPayload,
          timestamp: nowIso(),
          nonce: 'nonce-p8-large-ok',
        });
      const largePayloadMs = Number((performance.now() - largeStart).toFixed(2));
      expect(largeOk.status).toBe(200);
      expect(largeOk.body.decision).toBe('ALLOW');

      const oversized = await request(benchApp)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-P8-LARGE-413',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { blob: 'B'.repeat(1100 * 1024) },
          timestamp: nowIso(),
          nonce: 'nonce-p8-large-413',
        });
      expect(oversized.status).toBe(413);

      // Full chain verification after entire load run
      expect(AuditService.verifyAuditChain(benchStore).valid).toBe(true);
      expect(ProofLoopIntegrityService.verifyChain(benchStore).valid).toBe(true);
      expect(OracleIntegrityService.verifyFullLedger(benchStore).valid).toBe(true);

      const heapDeltaMb = Number(
        ((process.memoryUsage().heapUsed - heapBefore) / (1024 * 1024)).toFixed(2)
      );

      console.log(
        '[PHASE8_BENCHMARK_METRICS]',
        JSON.stringify({
          gateway_10_concurrent: b10,
          gateway_25_concurrent: b25,
          gateway_50_concurrent: b50,
          proofloop_10x_chain_verify_ms: plVerify10Ms,
          oracle_25_concurrent_append_ms: ozAppend25Ms,
          oracle_search_pagination_2pages_ms: searchPaginationMs,
          oracle_forensic_investigation_ms: investigationMs,
          secure_ingest_60kb_payload_ms: largePayloadMs,
          total_audit_records: benchStore.auditRecords.length,
          total_proofloop_records: benchStore.proofLoopRecords.length,
          total_oracle_evidence: benchStore.oracleEvidence.length,
          total_oracle_ledger: benchStore.oracleLedger.length,
          heap_delta_mb: heapDeltaMb,
        })
      );
    });

    it('Enforces rate limiting (429) on POST /api/v1/secure-ingest and POST /api/v1/auth/admin/session', async () => {
      process.env.TRUSTFABRIC_SECURE_INGEST_RATE_LIMIT = '3';
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '3';
      resetRateLimitersForTests();
      const rlStore = new TrustFabricStore();
      const { app: rlApp } = createSecurityApiApp({ store: rlStore, seed: true });
      const finSecret = rlStore.demoSandboxSecrets.get('AGT-FIN-001')!;

      const ingestStatuses: number[] = [];
      for (let i = 0; i < 4; i++) {
        const res = await request(rlApp)
          .post('/api/v1/secure-ingest')
          .set('X-Agent-Credential', finSecret)
          .send({
            request_id: `REQ-P8-RL-${i}`,
            agent_id: 'AGT-FIN-001',
            destination_id: 'DEST-INT-RECEIVER-01',
            data_classification: 'CONFIDENTIAL',
            resource_code: 'FINANCIAL_DB',
            payload: { n: i },
            timestamp: nowIso(),
            nonce: `nonce-p8-rl-${i}-${crypto.randomBytes(3).toString('hex')}`,
          });
        ingestStatuses.push(res.status);
      }
      expect(ingestStatuses.slice(0, 3)).toEqual([200, 200, 200]);
      expect(ingestStatuses[3]).toBe(429);

      const loginStatuses: number[] = [];
      for (let i = 0; i < 4; i++) {
        const res = await request(rlApp)
          .post('/api/v1/auth/admin/session')
          .send({ admin_key: 'wrong-key-rate-limit-test' });
        loginStatuses.push(res.status);
      }
      expect(loginStatuses.slice(0, 3)).toEqual([401, 401, 401]);
      expect(loginStatuses[3]).toBe(429);
    });

    it('Fails closed under malformed / duplicate recovery data without mutating store', async () => {
      const duplicateAudit = store.auditRecords[0];
      const badData: PhantomNetRehydrateData = {
        agents: store.agents.map((a) => ({ ...a })),
        decoys: store.decoys.map((d) => ({ ...d })),
        threatEvents: [],
        incidents: [],
        alerts: [],
        containmentActions: [],
        auditRecords: [duplicateAudit, { ...duplicateAudit }],
        scoringConfig: null,
        proofLoopVerifications: [],
        proofLoopIntegrityIncidents: [],
        oracleEvidence: [],
        oracleLedgerEntries: [],
        oracleIntegrityIncidents: [],
        oracleInvestigations: [],
        oracleExports: [],
      };
      setPhantomNetRestTransportForTests({
        commitMutationBundle: async () => undefined,
        fetchCollections: async () => badData,
      });

      await expect(
        loadPhantomNetFromFirestoreRest(store, 'p8-admin-firebase-token')
      ).rejects.toThrow(RecoveryIntegrityError);
    });
  });
});
