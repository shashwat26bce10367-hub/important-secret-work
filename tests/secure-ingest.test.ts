import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import type { IngestPersistenceAdapter } from '../server/services/secureIngestService.ts';
import { TrustFabricStore } from '../server/store.ts';

const ADMIN_KEY = 'tf_admin_dev_change_me_before_prod';

function nowIso(): string {
  return new Date().toISOString();
}

describe('TRUSTFABRIC Phase 4A — Internal Secure Data Receiver (POST /api/v1/secure-ingest)', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];
  const originalMaxBytes = process.env.TRUSTFABRIC_MAX_REQUEST_BYTES;

  beforeEach(() => {
    resetRateLimitersForTests();
    delete process.env.TRUSTFABRIC_MAX_REQUEST_BYTES;
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
  });

  afterEach(() => {
    if (originalMaxBytes === undefined) {
      delete process.env.TRUSTFABRIC_MAX_REQUEST_BYTES;
    } else {
      process.env.TRUSTFABRIC_MAX_REQUEST_BYTES = originalMaxBytes;
    }
  });

  it('1. Authorized active agent: ALLOW and persists metadata without confidential raw payload', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-ALLOW-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: {
          batch_id: 'FIN-2026-11-22',
          ledger_total_usd: 1425000,
          records_count: 18,
        },
        timestamp: nowIso(),
        nonce: 'nonce-allow-00001',
      });

    expect(res.status).toBe(200);
    expect(res.body.decision).toBe('ALLOW');
    expect(res.body.request_id).toBe('REQ-ING-ALLOW-01');
    expect(res.body.destination_id).toBe('DEST-INT-RECEIVER-01');
    expect(res.body.event_id).toMatch(/^ING-/);
    expect(typeof res.body.timestamp).toBe('string');

    // Verify metadata persisted & confidential raw payload was NOT stored
    const savedExport = store.ingestExports.find(
      (e) => e.request_id === 'REQ-ING-ALLOW-01'
    );
    expect(savedExport).toBeDefined();
    expect(savedExport?.decision).toBe('ALLOW');
    expect(savedExport?.payload_stored).toBe(false);
    expect(savedExport?.stored_payload).toBeNull();
    expect(savedExport?.payload_sha256).toHaveLength(64);
    expect(
      store.ingestReplayRecords.some((r) => r.request_id === 'REQ-ING-ALLOW-01')
    ).toBe(true);
    expect(
      store.ingestNonces.some((n) => n.nonce === 'nonce-allow-00001')
    ).toBe(true);
  });

  it('2. Unknown agent / unverified credential: DENY and persists rejection', async () => {
    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', 'tf_demo_nonexistent_secret_value')
      .send({
        request_id: 'REQ-ING-UNK-01',
        agent_id: 'AGT-UNKNOWN-999',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'INTERNAL',
        payload: { sample: 'data' },
        timestamp: nowIso(),
        nonce: 'nonce-unk-00001',
      });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({
      decision: 'DENY',
      request_id: 'REQ-ING-UNK-01',
      error_code: 'AGENT_AUTH_FAILED',
      message: expect.any(String),
    });
    expect(
      store.ingestExports.some(
        (e) => e.request_id === 'REQ-ING-UNK-01' && e.decision === 'DENY'
      )
    ).toBe(true);
  });

  it('3. Revoked credential: DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const credId = store.credentials.find(
      (c) => c.agent_id === 'AGT-FIN-001' && c.is_active
    )!.id;

    await request(app)
      .post(`/api/v1/agents/AGT-FIN-001/credentials/${credId}/revoke`)
      .set('X-Admin-Key', ADMIN_KEY)
      .send({ reason: 'Phase 4A revocation drill' });

    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-REVOKED-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        payload: { batch: 1 },
        timestamp: nowIso(),
        nonce: 'nonce-revoked-00001',
      });

    expect(res.status).toBe(401);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('CREDENTIAL_REVOKED');
  });

  it('4. Expired credential: DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const cred = store.credentials.find(
      (c) => c.agent_id === 'AGT-FIN-001' && c.is_active
    )!;
    cred.expires_at = new Date(Date.now() - 60_000).toISOString();

    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-EXPIRED-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        payload: { batch: 2 },
        timestamp: nowIso(),
        nonce: 'nonce-expired-00001',
      });

    expect(res.status).toBe(401);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('CREDENTIAL_EXPIRED');
  });

  it('5. Missing export permission: DENY', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', resSecret)
      .send({
        request_id: 'REQ-ING-NOPERM-01',
        agent_id: 'AGT-RES-001',
        destination_id: 'DEST-ERP-ARCHIVE-01',
        data_classification: 'PUBLIC',
        resource_code: 'PUBLIC_REPORTS',
        payload: { report: 'Q4 synthesis' },
        timestamp: nowIso(),
        nonce: 'nonce-noperm-00001',
      });

    expect(res.status).toBe(403);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('MISSING_EXPORT_PERMISSION');
  });

  it('6. Unapproved destination & client-supplied URL rejection (never auto-approves app domain): DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    // Unknown destination_id
    const unapprovedRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-UNAPPR-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-ROGUE-S3-99',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { tx: 'export' },
        timestamp: nowIso(),
        nonce: 'nonce-unappr-00001',
      });

    expect(unapprovedRes.status).toBe(403);
    expect(unapprovedRes.body.decision).toBe('DENY');
    expect(unapprovedRes.body.error_code).toBe('UNAPPROVED_DESTINATION');

    // Client-supplied TRUSTFABRIC app domain URL in destination_id rejected
    const domainRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-DOMAIN-01',
        agent_id: 'AGT-FIN-001',
        destination_id:
          'https://ais-dev-besfnaiy2n6nvi7gt7htzi-878532112149.asia-northeast1.run.app/api/v1/secure-ingest',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { tx: 'export' },
        timestamp: nowIso(),
        nonce: 'nonce-domain-00001',
      });

    expect(domainRes.status).toBe(422);
    expect(domainRes.body.decision).toBe('DENY');
    expect(domainRes.body.error_code).toBe('MALFORMED_PAYLOAD');
  });

  it('7. Disabled destination: DENY', async () => {
    // Grant AGT-OPS-001 an export permission on INTERNAL_DOCUMENTS so permission check passes first
    await request(app)
      .post('/api/v1/agents/AGT-OPS-001/permissions')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        permission_code: 'internal.export',
        resource_target: 'INTERNAL_DOCUMENTS',
        action: 'export',
        delegable: false,
      });

    const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;
    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', opsSecret)
      .send({
        request_id: 'REQ-ING-DISDEST-01',
        agent_id: 'AGT-OPS-001',
        destination_id: 'DEST-LEGACY-DISABLED-01',
        data_classification: 'INTERNAL',
        resource_code: 'INTERNAL_DOCUMENTS',
        payload: { runbook: 'v2' },
        timestamp: nowIso(),
        nonce: 'nonce-disdest-00001',
      });

    expect(res.status).toBe(403);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('DISABLED_DESTINATION');
  });

  it('8. Confidential export without authorization: DENY', async () => {
    // Grant AGT-OPS-001 export permission on EMPLOYEE_DB (CONFIDENTIAL), but AGT-OPS-001 has NO confidential ALLOW policy on EMPLOYEE_DB
    await request(app)
      .post('/api/v1/agents/AGT-OPS-001/permissions')
      .set('X-Admin-Key', ADMIN_KEY)
      .send({
        permission_code: 'employee.export',
        resource_target: 'EMPLOYEE_DB',
        action: 'export',
        delegable: false,
      });

    const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;
    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', opsSecret)
      .send({
        request_id: 'REQ-ING-CONFDENY-01',
        agent_id: 'AGT-OPS-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'EMPLOYEE_DB',
        payload: { payroll: 'redacted' },
        timestamp: nowIso(),
        nonce: 'nonce-confdeny-00001',
      });

    expect(res.status).toBe(403);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('CONFIDENTIAL_EXPORT_UNAUTHORIZED');
  });

  it('9. Duplicate request ID: DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    const first = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-DUP-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { ledger: 'entry-1' },
        timestamp: nowIso(),
        nonce: 'nonce-dup-00001',
      });
    expect(first.status).toBe(200);
    expect(first.body.decision).toBe('ALLOW');

    const dup = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-DUP-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { ledger: 'entry-1' },
        timestamp: nowIso(),
        nonce: 'nonce-dup-00002',
      });
    expect(dup.status).toBe(409);
    expect(dup.body.decision).toBe('DENY');
    expect(dup.body.error_code).toBe('DUPLICATE_REQUEST_ID');
  });

  it('10. Replayed nonce: DENY', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    const first = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-NONCE-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { ledger: 'entry-1' },
        timestamp: nowIso(),
        nonce: 'nonce-replay-shared-99',
      });
    expect(first.status).toBe(200);

    const replayNonce = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-NONCE-02',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { ledger: 'entry-2' },
        timestamp: nowIso(),
        nonce: 'nonce-replay-shared-99',
      });
    expect(replayNonce.status).toBe(409);
    expect(replayNonce.body.decision).toBe('DENY');
    expect(replayNonce.body.error_code).toBe('REPLAYED_NONCE');
  });

  it('11. Oversized request exceeding TRUSTFABRIC_MAX_REQUEST_BYTES: DENY', async () => {
    process.env.TRUSTFABRIC_MAX_REQUEST_BYTES = '1024';
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    const res = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-BIG-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { blob: 'A'.repeat(4096) },
        timestamp: nowIso(),
        nonce: 'nonce-big-00001',
      });

    expect(res.status).toBe(413);
    expect(res.body.decision).toBe('DENY');
    expect(res.body.error_code).toBe('PAYLOAD_TOO_LARGE');
  });

  it('12. Firestore persistence failure: fail closed with zero partial commits', async () => {
    const failingAdapter: IngestPersistenceAdapter = {
      async commitTransaction() {
        throw new Error('Simulated Cloud Firestore transaction unavailable');
      },
    };
    const failStore = new TrustFabricStore();
    const { app: failApp } = createSecurityApiApp({
      store: failStore,
      seed: true,
      ingestPersistence: failingAdapter,
    });

    const finSecret = failStore.demoSandboxSecrets.get('AGT-FIN-001')!;
    const initialAuditCount = failStore.auditRecords.length;

    const res = await request(failApp)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-FAILCLOSED-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { batch: 'critical' },
        timestamp: nowIso(),
        nonce: 'nonce-failclosed-00001',
      });

    expect(res.status).toBe(503);
    expect(res.body).toEqual({
      decision: 'DENY',
      request_id: 'REQ-ING-FAILCLOSED-01',
      error_code: 'PERSISTENCE_FAILURE',
      message: expect.stringContaining('failed closed'),
    });
    expect(failStore.ingestExports.length).toBe(0);
    expect(failStore.ingestReplayRecords.length).toBe(0);
    expect(failStore.ingestNonces.length).toBe(0);
    expect(failStore.auditRecords.length).toBe(initialAuditCount);
  });

  it('13. Blocks credential impersonation, classification downgrade, and malformed payloads', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const spoofRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', resSecret)
      .send({
        request_id: 'REQ-ING-SPOOF-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { test: true },
        timestamp: nowIso(),
        nonce: 'nonce-spoof-00001',
      });
    expect(spoofRes.status).toBe(403);
    expect(spoofRes.body.error_code).toBe('AGENT_IMPERSONATION_DENIED');

    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const downgradeRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-DOWN-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'PUBLIC',
        resource_code: 'FINANCIAL_DB',
        payload: { test: true },
        timestamp: nowIso(),
        nonce: 'nonce-downgrade-00001',
      });
    expect(downgradeRes.status).toBe(403);
    expect(downgradeRes.body.error_code).toBe('CLASSIFICATION_MISMATCH');

    const malformedRes = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-ING-BAD-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-INT-RECEIVER-01',
        data_classification: 'CONFIDENTIAL',
        payload: 'raw-string-not-supported',
        timestamp: nowIso(),
        nonce: 'nonce-bad-00001',
      });
    expect(malformedRes.status).toBe(422);
    expect(malformedRes.body.error_code).toBe('MALFORMED_PAYLOAD');
  });
});
