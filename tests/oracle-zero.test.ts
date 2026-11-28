import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { IdentityService } from '../server/services/identityService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import {
  type PhantomNetMutationBundle,
  type PhantomNetRehydrateData,
  RecoveryIntegrityError,
  loadPhantomNetFromFirestoreRest,
  setPhantomNetRestTransportForTests,
} from '../server/services/phantomNetPersistence.ts';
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

describe('TRUSTFABRIC Phase 7 — ORACLE ZERO Enterprise Audit, Evidence Vault & Forensic Intelligence', () => {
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
          uid: 'uid-admin-oz',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'valid-user-firebase-token') {
        return {
          uid: 'uid-user-oz',
          email: 'viewer@example.com',
          email_verified: true,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-admin-oz' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setPhantomNetRestTransportForTests(null);
  });

  it('1. Authorized finance request creates correlated ORACLE ZERO evidence & intact sequential ledger', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'ORACLE ZERO authorized finance audit test',
        request_id: 'REQ-OZ-01-ALLOW',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('ALLOW');

    const token = await getAdminBearer(app);
    const searchRes = await request(app)
      .get('/api/v1/oracle/evidence/search?request_id=REQ-OZ-01-ALLOW')
      .set('Authorization', `Bearer ${token}`);

    expect(searchRes.status).toBe(200);
    expect(searchRes.body.items.length).toBeGreaterThanOrEqual(3);

    const modules = new Set(searchRes.body.items.map((e: { source_module: string }) => e.source_module));
    expect(modules.has('SECURITY_GATEWAY')).toBe(true);
    expect(modules.has('PROOFLOOP')).toBe(true);
    expect(modules.has('ORACLE_ZERO')).toBe(true);

    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);
    expect(verifyRes.body.status).toBe('INTACT');
  });

  it('2. Unauthorized finance request creates DENY evidence with correlated provenance', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'write',
        purpose: 'Unauthorized write probe',
        request_id: 'REQ-OZ-02-DENY',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');

    const token = await getAdminBearer(app);
    const searchRes = await request(app)
      .get('/api/v1/oracle/evidence/search?request_id=REQ-OZ-02-DENY&decision=DENY')
      .set('Authorization', `Bearer ${token}`);

    expect(searchRes.status).toBe(200);
    expect(searchRes.body.items.length).toBeGreaterThanOrEqual(2);
    const gwEv = searchRes.body.items.find(
      (e: { source_module: string }) => e.source_module === 'SECURITY_GATEWAY'
    );
    expect(gwEv).toBeDefined();
    expect(gwEv.decision).toBe('DENY');

    const provRes = await request(app)
      .get(`/api/v1/oracle/provenance/${gwEv.evidence_id}`)
      .set('Authorization', `Bearer ${token}`);
    expect(provRes.status).toBe(200);
    expect(provRes.body.provenance_valid).toBe(true);
    expect(provRes.body.source_record_exists).toBe(true);
  });

  it('3. Revoked credential attempt produces correlated ORACLE ZERO evidence & forensic timeline', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const cred = store.credentials.find((c) => c.agent_id === 'AGT-FIN-001' && c.is_active)!;
    expect(cred).toBeDefined();
    IdentityService.revokeCredential(store, 'AGT-FIN-001', cred.id, 'Compromised in ORACLE test');

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Attempt with revoked credential',
        request_id: 'REQ-OZ-03-REVOKED',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');

    const token = await getAdminBearer(app);
    const invRes = await request(app)
      .post('/api/v1/oracle/forensics/investigate')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-OZ-03-REVOKED',
        title: 'Revoked Credential Forensics',
      });

    expect(invRes.status).toBe(201);
    expect(invRes.body.matched_evidence_ids.length).toBeGreaterThanOrEqual(2);
    expect(invRes.body.timeline.length).toBeGreaterThanOrEqual(2);
    expect(invRes.body.integrity_summary.all_matched_evidence_intact).toBe(true);
  });

  it('4. Confidential export rejection evidence correlated across Gateway & Secure Data Receiver', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    // Gateway confidential export rejection
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        purpose: 'Attempt confidential exfiltration to external sink',
        destination: 'https://unapproved.attacker.example/dump',
        request_id: 'REQ-OZ-04-GW-EXP',
      });
    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');

    // Secure Data Receiver rejection
    const ingRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-OZ-04-ING-EXP',
        nonce: 'nonce_oz_04_deny_001',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-UNAPPROVED-EXT',
        resource_code: 'FINANCIAL_DB',
        data_classification: 'CONFIDENTIAL',
        timestamp: new Date().toISOString(),
        payload: { sensitive: 'do-not-leak-in-oracle-evidence' },
      });
    expect(ingRes.status).toBe(403);

    const token = await getAdminBearer(app);
    const dsRes = await request(app)
      .get('/api/v1/oracle/evidence/search?request_id=REQ-OZ-04-GW-EXP')
      .set('Authorization', `Bearer ${token}`);
    expect(dsRes.status).toBe(200);
    expect(
      dsRes.body.items.some((e: { source_module: string }) => e.source_module === 'DATASHADOW')
    ).toBe(true);

    const sdrRes = await request(app)
      .get('/api/v1/oracle/evidence/search?request_id=REQ-OZ-04-ING-EXP')
      .set('Authorization', `Bearer ${token}`);
    expect(sdrRes.status).toBe(200);
    const sdrEv = sdrRes.body.items.find(
      (e: { source_module: string }) => e.source_module === 'SECURE_DATA_RECEIVER'
    );
    expect(sdrEv).toBeDefined();
    expect(sdrEv.decision).toBe('DENY');
    // Confidential raw payload must never be stored in ORACLE metadata
    expect(JSON.stringify(sdrEv.metadata)).not.toContain('do-not-leak-in-oracle-evidence');
  });

  it('5. PHANTOMNET decoy access produces correlated threat signal & security incident evidence', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const decoy = store.decoys[0];
    expect(decoy).toBeDefined();

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: decoy.resource_code,
        action: 'read',
        purpose: 'Decoy honeypot touch test',
        request_id: 'REQ-OZ-05-DECOY',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');

    const token = await getAdminBearer(app);
    const searchRes = await request(app)
      .get('/api/v1/oracle/evidence/search?request_id=REQ-OZ-05-DECOY&source_module=PHANTOMNET')
      .set('Authorization', `Bearer ${token}`);

    expect(searchRes.status).toBe(200);
    const types = new Set(searchRes.body.items.map((e: { evidence_type: string }) => e.evidence_type));
    expect(types.has('THREAT_SIGNAL')).toBe(true);
    expect(types.has('SECURITY_INCIDENT')).toBe(true);
  });

  it('6. PROOFLOOP VERIFIED record is correlated in ORACLE ZERO with verified provenance', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Verify PROOFLOOP VERIFIED correlation',
        request_id: 'REQ-OZ-06-PL-VERIFIED',
      });

    expect(gwRes.status).toBe(200);
    const plId = gwRes.body.proofloop_verification_id;

    const token = await getAdminBearer(app);
    const searchRes = await request(app)
      .get(`/api/v1/oracle/evidence/search?verification_id=${plId}&source_module=PROOFLOOP`)
      .set('Authorization', `Bearer ${token}`);

    expect(searchRes.status).toBe(200);
    expect(searchRes.body.items.length).toBe(1);
    expect(searchRes.body.items[0].proofloop_status).toBe('VERIFIED');
    expect(searchRes.body.items[0].evidence_status).toBe('VERIFIED');
  });

  it('7. PROOFLOOP VERIFICATION_FAILED record is automatically correlated and flagged in ORACLE ZERO', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Seed transaction before forcing PROOFLOOP mismatch',
        request_id: 'REQ-OZ-07-PL-FAIL',
      });
    expect(gwRes.status).toBe(200);

    // Corrupt transaction snapshot decision so independent manual re-verification fails
    const snap = store.proofLoopEvidenceSnapshots.get('REQ-OZ-07-PL-FAIL')!;
    snap.original_gateway_decision = 'DENY';

    const token = await getAdminBearer(app);
    const reverifyRes = await request(app)
      .post('/api/v1/proofloop/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        request_id: 'REQ-OZ-07-PL-FAIL',
        allow_reverify: true,
      });

    expect(reverifyRes.status).toBe(201);
    expect(reverifyRes.body.verification_status).toBe('VERIFICATION_FAILED');

    const ozSearch = await request(app)
      .get(
        `/api/v1/oracle/evidence/search?verification_id=${reverifyRes.body.verification_id}&source_module=PROOFLOOP`
      )
      .set('Authorization', `Bearer ${token}`);
    expect(ozSearch.status).toBe(200);
    expect(ozSearch.body.items.length).toBe(1);
    expect(ozSearch.body.items[0].proofloop_status).toBe('VERIFICATION_FAILED');
    expect(ozSearch.body.items[0].evidence_status).toBe('FLAGGED');
  });

  it('8. Missing source evidence is detected honestly as MISSING_EVIDENCE with integrity incident', async () => {
    const token = await getAdminBearer(app);
    const idxRes = await request(app)
      .post('/api/v1/oracle/evidence/index')
      .set('Authorization', `Bearer ${token}`)
      .send({
        evidence_type: 'ACCESS_DECISION',
        source_module: 'SECURITY_GATEWAY',
        source_record_id: 'REQ-NONEXISTENT-9999',
        request_id: 'REQ-NONEXISTENT-9999',
        agent_id: 'AGT-FIN-001',
        summary: 'Orphan evidence referencing non-existent source record',
      });
    expect(idxRes.status).toBe(201);

    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.status).toBe('MISSING_EVIDENCE');
    expect(verifyRes.body.missing_source_references.length).toBeGreaterThanOrEqual(1);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'MISSING_SOURCE_EVIDENCE')
    ).toBe(true);
  });

  it('9. Tampered evidence digest is detected as TAMPERED and historical digest is never silently repaired', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Tamper evidence digest test',
        request_id: 'REQ-OZ-09-TAMPER',
      });

    const target = store.oracleEvidence[0];
    const originalDigest = target.evidence_digest;
    target.summary = 'MUTATED SUMMARY AFTER RECORDING';

    const token = await getAdminBearer(app);
    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.status).toBe('TAMPERED');
    expect(verifyRes.body.tampered_evidence.some((t: { evidence_id: string }) => t.evidence_id === target.evidence_id)).toBe(true);
    // Stored digest MUST remain untouched (never silently recomputed/repaired)
    expect(target.evidence_digest).toBe(originalDigest);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'TAMPERED_EVIDENCE')
    ).toBe(true);
  });

  it('10. Broken ledger hash & broken previous link detected as BROKEN_CHAIN / TAMPERED', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Broken ledger chain test',
        request_id: 'REQ-OZ-10-BROKEN',
      });

    expect(store.oracleLedger.length).toBeGreaterThanOrEqual(2);
    store.oracleLedger[1].previous_ledger_hash = 'f'.repeat(64);

    const token = await getAdminBearer(app);
    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(['BROKEN_CHAIN', 'TAMPERED']).toContain(verifyRes.body.status);
    expect(verifyRes.body.broken_links.length).toBeGreaterThanOrEqual(1);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'BROKEN_LEDGER_LINK')
    ).toBe(true);
  });

  it('11. Missing sequence number detected in ledger integrity verification', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Missing sequence test',
        request_id: 'REQ-OZ-11-SEQGAP',
      });

    expect(store.oracleLedger.length).toBeGreaterThanOrEqual(3);
    // Remove sequence #2 to create a gap
    store.oracleLedger.splice(1, 1);

    const token = await getAdminBearer(app);
    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.missing_sequences).toContain(2);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'MISSING_SEQUENCE')
    ).toBe(true);
  });

  it('12. Duplicate evidence ID rejected with 409 and duplicate ledger entry detected by integrity verifier', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Duplicate detection test',
        request_id: 'REQ-OZ-12-DUP',
      });

    const token = await getAdminBearer(app);
    const existingId = store.oracleEvidence[0].evidence_id;

    // Duplicate evidence_id via API -> 409 Conflict
    const dupRes = await request(app)
      .post('/api/v1/oracle/evidence/index')
      .set('Authorization', `Bearer ${token}`)
      .send({
        evidence_id: existingId,
        evidence_type: 'ACCESS_DECISION',
        source_module: 'SECURITY_GATEWAY',
        source_record_id: 'REQ-OZ-12-DUP',
        request_id: 'REQ-OZ-12-DUP',
        summary: 'Duplicate evidence ID attempt',
      });
    expect(dupRes.status).toBe(409);

    // Inject duplicate ledger entry directly -> detected by verifyFullLedger
    store.oracleLedger.push({ ...store.oracleLedger[0] });
    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.duplicate_entries.length).toBeGreaterThanOrEqual(1);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'DUPLICATE_LEDGER_ENTRY')
    ).toBe(true);
  });

  it('13. Concurrent ledger appends serialize safely with unbroken sequential numbering', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Seed valid source record for concurrent indexing',
        request_id: 'REQ-OZ-13-CONC',
      });

    const token = await getAdminBearer(app);
    const beforeCount = store.oracleLedger.length;

    const parallel = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        request(app)
          .post('/api/v1/oracle/evidence/index')
          .set('Authorization', `Bearer ${token}`)
          .send({
            evidence_type: 'ACCESS_DECISION',
            source_module: 'SECURITY_GATEWAY',
            source_record_id: 'REQ-OZ-13-CONC',
            request_id: 'REQ-OZ-13-CONC',
            agent_id: 'AGT-FIN-001',
            resource_id: 'FINANCIAL_DB',
            decision: 'ALLOW',
            summary: `Concurrent append #${idx + 1}`,
          })
      )
    );

    for (const r of parallel) {
      expect(r.status).toBe(201);
    }

    expect(store.oracleLedger.length).toBe(beforeCount + 10);
    // Verify strictly monotonic 1..N sequence numbers
    store.oracleLedger.forEach((entry, idx) => {
      expect(entry.sequence_number).toBe(idx + 1);
    });

    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);
    expect(verifyRes.body.status).toBe('INTACT');
  });

  it('14. Unauthorized evidence search returns 401 (and non-admin Firebase user returns 403)', async () => {
    const unauth = await request(app).get('/api/v1/oracle/evidence/search?q=FIN');
    expect(unauth.status).toBe(401);

    const nonAdmin = await request(app)
      .get('/api/v1/oracle/evidence/search?q=FIN')
      .set('Authorization', 'Bearer valid-user-firebase-token');
    expect(nonAdmin.status).toBe(403);
  });

  it('15. Unauthorized forensic investigation returns 401 (and non-admin Firebase user returns 403)', async () => {
    const unauth = await request(app)
      .post('/api/v1/oracle/forensics/investigate')
      .send({ agent_id: 'AGT-FIN-001' });
    expect(unauth.status).toBe(401);

    const nonAdmin = await request(app)
      .post('/api/v1/oracle/forensics/investigate')
      .set('Authorization', 'Bearer valid-user-firebase-token')
      .send({ agent_id: 'AGT-FIN-001' });
    expect(nonAdmin.status).toBe(403);
  });

  it('16. Unauthorized evidence export returns 401 (and non-admin Firebase user returns 403)', async () => {
    const unauth = await request(app)
      .post('/api/v1/oracle/evidence/export')
      .send({ format: 'JSON' });
    expect(unauth.status).toBe(401);

    const nonAdmin = await request(app)
      .post('/api/v1/oracle/evidence/export')
      .set('Authorization', 'Bearer valid-user-firebase-token')
      .send({ format: 'CSV' });
    expect(nonAdmin.status).toBe(403);
  });

  it('17. Evidence provenance mismatch is detected by provenance check & ledger verification', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Seed genuine source record for provenance mismatch test',
        request_id: 'REQ-OZ-17-PROV',
      });

    const token = await getAdminBearer(app);
    // Index an evidence record referencing REQ-OZ-17-PROV but falsely claiming a different agent_id
    const idxRes = await request(app)
      .post('/api/v1/oracle/evidence/index')
      .set('Authorization', `Bearer ${token}`)
      .send({
        evidence_type: 'ACCESS_DECISION',
        source_module: 'SECURITY_GATEWAY',
        source_record_id: 'REQ-OZ-17-PROV',
        request_id: 'REQ-OZ-17-PROV',
        agent_id: 'AGT-RES-001', // mismatch vs AGT-FIN-001 on REQ-OZ-17-PROV
        summary: 'Mismatched provenance agent claim',
      });
    expect(idxRes.status).toBe(201);
    const badEvId = idxRes.body.evidence.evidence_id;

    const provRes = await request(app)
      .get(`/api/v1/oracle/provenance/${badEvId}`)
      .set('Authorization', `Bearer ${token}`);
    expect(provRes.status).toBe(200);
    expect(provRes.body.provenance_valid).toBe(false);
    expect(provRes.body.provenance_issues.length).toBeGreaterThanOrEqual(1);

    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(false);
    expect(verifyRes.body.provenance_mismatches.length).toBeGreaterThanOrEqual(1);
    expect(
      store.oracleIntegrityIncidents.some((i) => i.failure_type === 'PROVENANCE_MISMATCH')
    ).toBe(true);
  });

  it('18. Synthetic demo evidence is explicitly marked SYNTHETIC_DEMO_EVIDENCE and never treated as original', async () => {
    const token = await getAdminBearer(app);
    const simRes = await request(app)
      .post('/api/v1/gateway/simulate')
      .set('Authorization', `Bearer ${token}`)
      .send({ scenario_id: 'phantom-scenario-6-gateway-bypass' });
    expect(simRes.status).toBe(200);

    const searchRes = await request(app)
      .get('/api/v1/oracle/evidence/search?provenance_category=SYNTHETIC_DEMO_EVIDENCE')
      .set('Authorization', `Bearer ${token}`);
    expect(searchRes.status).toBe(200);
    expect(searchRes.body.items.length).toBeGreaterThanOrEqual(1);
    for (const item of searchRes.body.items) {
      expect(item.is_synthetic_demo).toBe(true);
      expect(item.provenance_category).toBe('SYNTHETIC_DEMO_EVIDENCE');
      expect(item.retention_classification).toBe('DEMO_EPHEMERAL');
    }

    // Correlation graph also marks synthetic nodes cleanly
    const graphRes = await request(app)
      .get('/api/v1/oracle/graph')
      .set('Authorization', `Bearer ${token}`);
    expect(graphRes.status).toBe(200);
    expect(graphRes.body.synthetic_node_count).toBeGreaterThanOrEqual(1);

    // Export flags contains_synthetic_demo_data: true
    const expRes = await request(app)
      .post('/api/v1/oracle/evidence/export')
      .set('Authorization', `Bearer ${token}`)
      .send({ format: 'JSON', include_synthetic_demo: true });
    expect(expRes.status).toBe(201);
    expect(expRes.body.export_record.contains_synthetic_demo_data).toBe(true);
  });

  it('19. Operator-persisted ORACLE ZERO evidence & ledger recover cleanly with verified chain', async () => {
    let savedOracleEv: PhantomNetRehydrateData['oracleEvidence'] = [];
    let savedOracleLedger: PhantomNetRehydrateData['oracleLedgerEntries'] = [];
    let savedProofLoop: PhantomNetRehydrateData['proofLoopVerifications'] = [];
    let savedAudits: PhantomNetRehydrateData['auditRecords'] = structuredClone(store.auditRecords);

    setPhantomNetRestTransportForTests({
      async commitMutationBundle(bundle: PhantomNetMutationBundle) {
        savedOracleEv = [...(savedOracleEv ?? []), ...structuredClone(bundle.newOracleEvidence)];
        savedOracleLedger = [
          ...(savedOracleLedger ?? []),
          ...structuredClone(bundle.newOracleLedgerEntries),
        ];
        savedProofLoop = [
          ...(savedProofLoop ?? []),
          ...structuredClone(bundle.newProofLoopRecords),
        ];
        savedAudits = [...(savedAudits ?? []), ...structuredClone(bundle.newAuditRecords)];
      },
      async fetchCollections() {
        return {
          oracleEvidence: structuredClone(savedOracleEv),
          oracleLedgerEntries: structuredClone(savedOracleLedger),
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
        purpose: 'Operator Firestore REST persistence for ORACLE ZERO',
        request_id: 'REQ-OZ-19-PERSIST',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.persisted_to_firestore).toBe(true);
    expect(savedOracleEv!.length).toBeGreaterThanOrEqual(3);
    expect(savedOracleLedger!.length).toBe(savedOracleEv!.length);
    expect(store.oracleEvidence[0].persistence_scope).toBe('OPERATOR_FIRESTORE_REST');

    // Recover into a fresh server store -> succeeds and verifies full ORACLE ledger
    const freshStore = new TrustFabricStore();
    createSecurityApiApp({ store: freshStore, seed: true });
    const recovered = await loadPhantomNetFromFirestoreRest(
      freshStore,
      'valid-admin-firebase-token'
    );
    expect(recovered.oracle_ledger_verified).toBe(true);
    expect(recovered.counts.oracle_evidence).toBe(savedOracleEv!.length);
    expect(recovered.counts.oracle_ledger_entries).toBe(savedOracleLedger!.length);
    expect(freshStore.oracleEvidence.length).toBe(savedOracleEv!.length);
    expect(freshStore.oracleLedger.length).toBe(savedOracleLedger!.length);
  });

  it('20. Corrupted ORACLE ZERO recovery fails closed with RecoveryIntegrityError and rolls back cleanly', async () => {
    let savedOracleEv: PhantomNetRehydrateData['oracleEvidence'] = [];
    let savedOracleLedger: PhantomNetRehydrateData['oracleLedgerEntries'] = [];

    setPhantomNetRestTransportForTests({
      async commitMutationBundle(bundle: PhantomNetMutationBundle) {
        savedOracleEv = [...(savedOracleEv ?? []), ...structuredClone(bundle.newOracleEvidence)];
        savedOracleLedger = [
          ...(savedOracleLedger ?? []),
          ...structuredClone(bundle.newOracleLedgerEntries),
        ];
      },
      async fetchCollections() {
        return {
          oracleEvidence: structuredClone(savedOracleEv),
          oracleLedgerEntries: structuredClone(savedOracleLedger),
        };
      },
    });

    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .set('X-Firebase-Id-Token', 'valid-admin-firebase-token')
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Seed before corrupting recovered ORACLE ZERO ledger',
        request_id: 'REQ-OZ-20-CORRUPT',
      });

    expect(savedOracleEv!.length).toBeGreaterThanOrEqual(3);

    // Tamper saved ORACLE evidence before recovery
    savedOracleEv![0].summary = 'CORRUPTED IN TRANSIT';

    const freshStore = new TrustFabricStore();
    createSecurityApiApp({ store: freshStore, seed: true });
    await expect(
      loadPhantomNetFromFirestoreRest(freshStore, 'valid-admin-firebase-token')
    ).rejects.toBeInstanceOf(RecoveryIntegrityError);

    // Store must roll back cleanly (fail-closed)
    expect(freshStore.oracleEvidence.length).toBe(0);
    expect(freshStore.oracleLedger.length).toBe(0);
  });

  it('21. Export (JSON & CSV) generates its own AuditService & ORACLE ledger trail, redacts secrets, generates 7-domain compliance summary, and never alters Gateway/PROOFLOOP authority', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const permsBefore = store.permissions.length;

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'delete',
        purpose: 'Verify ORACLE export self-audit & read-only authority',
        request_id: 'REQ-OZ-21-EXPORT',
      });
    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');

    const token = await getAdminBearer(app);
    const auditBefore = store.auditRecords.length;
    const ledgerBefore = store.oracleLedger.length;

    // JSON Export
    const jsonExp = await request(app)
      .post('/api/v1/oracle/evidence/export')
      .set('Authorization', `Bearer ${token}`)
      .send({
        format: 'JSON',
        request_id: 'REQ-OZ-21-EXPORT',
        reason: 'Audit export verification',
      });
    expect(jsonExp.status).toBe(201);
    expect(jsonExp.body.export_record.audit_record_id).toMatch(/^EV-/);
    expect(jsonExp.body.export_record.oracle_evidence_id).toMatch(/^OEV-/);
    expect(jsonExp.body.report_payload.legally_admissible).toBe(false);
    expect(jsonExp.body.report_payload.independently_certified).toBe(false);
    expect(JSON.stringify(jsonExp.body.report_payload)).not.toContain(resSecret);
    expect(store.auditRecords.length).toBe(auditBefore + 1);
    expect(store.oracleLedger.length).toBe(ledgerBefore + 1);

    // CSV Export
    const csvExp = await request(app)
      .post('/api/v1/oracle/evidence/export')
      .set('Authorization', `Bearer ${token}`)
      .send({
        format: 'CSV',
        request_id: 'REQ-OZ-21-EXPORT',
      });
    expect(csvExp.status).toBe(201);
    expect(typeof csvExp.body.csv_content).toBe('string');
    expect(csvExp.body.csv_content).toContain('evidence_id,evidence_type,source_module');
    expect(store.auditRecords.length).toBe(auditBefore + 2);
    expect(store.oracleLedger.length).toBe(ledgerBefore + 2);

    // Compliance 7-domain report (explicit non-certification disclaimer)
    const compRes = await request(app)
      .post('/api/v1/oracle/reports/generate')
      .set('Authorization', `Bearer ${token}`)
      .send({ include_synthetic_demo: true });
    expect(compRes.status).toBe(201);
    expect(compRes.body.domains.length).toBe(7);
    expect(compRes.body.certification_disclaimer).toContain('NOT');

    // Verify full chain remains INTACT after self-referential export records!
    const verifyRes = await request(app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', `Bearer ${token}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);
    expect(verifyRes.body.status).toBe('INTACT');

    // Confirm ORACLE ZERO did not mutate permissions, Gateway decisions, or PROOFLOOP records
    expect(store.permissions.length).toBe(permsBefore);
    const origReq = store.accessRequests.find((r) => r.request_id === 'REQ-OZ-21-EXPORT')!;
    expect(origReq.decision).toBe('DENY');
    const origPl = store.proofLoopRecords.find((r) => r.request_id === 'REQ-OZ-21-EXPORT')!;
    expect(origPl.original_gateway_decision).toBe('DENY');
    expect(OracleZeroService.getHealth(store).autonomous_durable_persistence).toBe(false);
  });
});
