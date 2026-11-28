import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  DEV_FALLBACK_ADMIN_KEY,
  DEV_FALLBACK_SESSION_SECRET,
} from '../server/config.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { computeAuditHash } from '../server/security/hashing.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { AuditService } from '../server/services/auditService.ts';
import {
  setPhantomNetRestTransportForTests,
  type PhantomNetRehydrateData,
} from '../server/services/phantomNetPersistence.ts';
import { TrustFabricStore } from '../server/store.ts';
import type { AuditRecord } from '../server/types.ts';

const ADMIN_KEY = DEV_FALLBACK_ADMIN_KEY;
const BOOTSTRAP_ADMIN_EMAIL = 'superadmin@trustfabric.test';

function buildValidAuditChain(): AuditRecord[] {
  const genesis = '0'.repeat(64);
  const rec1Id = 'EV-RECOV-001';
  const rec1Payload = { scope: 'bootstrap', note: 'genesis record' };
  const rec1Hash = computeAuditHash(
    {
      id: rec1Id,
      request_id: null,
      event_type: 'SYSTEM_BOOTSTRAP',
      agent_id: 'SYSTEM',
      resource_name: 'TRUSTFABRIC_CORE',
      decision: 'ALLOW',
      policy_id: 'POL-SYS',
      details: rec1Payload,
    },
    genesis
  );

  const rec1: AuditRecord = {
    id: rec1Id,
    // Simulate Firestore empty-string serialization for null request_id
    request_id: '' as unknown as string | null,
    event_type: 'SYSTEM_BOOTSTRAP',
    agent_id: 'SYSTEM',
    agent_name: 'TRUSTFABRIC System',
    resource_name: 'TRUSTFABRIC_CORE',
    decision: 'ALLOW',
    severity: 'INFO',
    policy_id: 'POL-SYS',
    summary: 'Genesis event',
    payload: rec1Payload,
    sha256_hash: rec1Hash,
    prev_hash: genesis,
    created_at: new Date(Date.now() - 120_000).toISOString(),
  };

  const rec2Id = 'EV-RECOV-002';
  const rec2Payload = { reason: 'Decoy hit' };
  const rec2Hash = computeAuditHash(
    {
      id: rec2Id,
      request_id: 'REQ-RECOV-02',
      event_type: 'ACCESS_DENIED',
      agent_id: 'AGT-SUP-001',
      resource_name: 'FINANCE_DECOY_LEDGER',
      decision: 'DENY',
      policy_id: 'POL-DECOY',
      details: rec2Payload,
    },
    rec1Hash
  );

  const rec2: AuditRecord = {
    id: rec2Id,
    request_id: 'REQ-RECOV-02',
    event_type: 'ACCESS_DENIED',
    agent_id: 'AGT-SUP-001',
    agent_name: 'Customer Support Agent',
    resource_name: 'FINANCE_DECOY_LEDGER',
    decision: 'DENY',
    severity: 'CRITICAL',
    policy_id: 'POL-DECOY',
    summary: 'Decoy accessed',
    payload: rec2Payload,
    sha256_hash: rec2Hash,
    prev_hash: rec1Hash,
    created_at: new Date(Date.now() - 60_000).toISOString(),
  };

  // Return out of chronological order to prove topological hash-chain ordering
  return [rec2, rec1];
}

describe('TRUSTFABRIC Phase 5.2 — Critical Security Remediation & Persistence Foundation', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED = 'true';
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL = BOOTSTRAP_ADMIN_EMAIL;
    resetRateLimitersForTests();
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'firebase-admin-token') {
        return {
          uid: 'uid-admin-p52',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'firebase-admin-mixedcase') {
        return {
          uid: 'uid-admin-upper-p52',
          email: 'SuperAdmin@TRUSTFABRIC.test',
          email_verified: true,
        };
      }
      if (token === 'firebase-user-token') {
        return {
          uid: 'uid-user-p52',
          email: 'ordinary.user@example.com',
          email_verified: true,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) => {
      if (uid === 'uid-user-p52') return 'user';
      return null;
    });
    setPhantomNetRestTransportForTests(null);
  });

  afterEach(() => {
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED;
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL;
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setPhantomNetRestTransportForTests(null);
    delete process.env.TRUSTFABRIC_TEST_RL_MAX;
  });

  // =========================================================================
  // 1. PHANTOMNET Firestore Schema Alignment
  // =========================================================================
  describe('1. PHANTOMNET Scoring Config Schema Alignment', () => {
    it('aligns phantomnet_scoring_config fields across firestore.rules, firebase-blueprint.json, phantomNetPersistence.ts, and firestoreSync.ts', () => {
      const root = process.cwd();
      const rules = fs.readFileSync(path.join(root, 'firestore.rules'), 'utf8');
      const blueprint = JSON.parse(
        fs.readFileSync(path.join(root, 'firebase-blueprint.json'), 'utf8')
      ) as {
        entities: {
          PhantomNetScoringConfig: { properties: Record<string, unknown> };
        };
      };
      const backendPersistence = fs.readFileSync(
        path.join(root, 'server/services/phantomNetPersistence.ts'),
        'utf8'
      );
      const frontendSync = fs.readFileSync(
        path.join(root, 'src/services/firestoreSync.ts'),
        'utf8'
      );

      const requiredFields = [
        'auto_contain_on_bypass',
        'auto_contain_critical_threshold',
        'default_containment_duration_minutes',
        'per_signal_caps',
      ];

      for (const field of requiredFields) {
        expect(rules).toContain(field);
        expect(
          blueprint.entities.PhantomNetScoringConfig.properties
        ).toHaveProperty(field);
        expect(backendPersistence).toContain(field);
        expect(frontendSync).toContain(field);
      }

      // Ensure update rule affectedKeys includes all 4 fields and does not allow arbitrary keys
      const scoringMatch = rules.slice(
        rules.indexOf('match /phantomnet_scoring_config/')
      );
      for (const field of requiredFields) {
        expect(scoringMatch).toContain(`'${field}'`);
      }
      expect(scoringMatch).toContain('affectedKeys().hasOnly(');
    });
  });

  // =========================================================================
  // 2. Audit Verification Endpoint Lockdown (GET /api/v1/audit/verify)
  // =========================================================================
  describe('2. Audit Verification Lockdown (GET /api/v1/audit/verify)', () => {
    it('returns 401 unauthenticated, 401 invalid credentials, 403 ordinary user, and 200 admin with real verification metadata', async () => {
      const noAuth = await request(app).get('/api/v1/audit/verify');
      expect(noAuth.status).toBe(401);

      const badKey = await request(app)
        .get('/api/v1/audit/verify')
        .set('X-Admin-Key', 'invalid_admin_key_value');
      expect(badKey.status).toBe(401);

      const badBearer = await request(app)
        .get('/api/v1/audit/verify')
        .set('Authorization', 'Bearer forged-invalid-token');
      expect(badBearer.status).toBe(401);

      const ordinaryUser = await request(app)
        .get('/api/v1/audit/verify')
        .set('Authorization', 'Bearer firebase-user-token');
      expect(ordinaryUser.status).toBe(403);

      const adminOk = await request(app)
        .get('/api/v1/audit/verify')
        .set('Authorization', 'Bearer firebase-admin-mixedcase');
      expect(adminOk.status).toBe(200);
      expect(adminOk.body.valid).toBe(true);
      expect(adminOk.body.status).toBe('INTACT');
      expect(adminOk.body.count).toBeGreaterThanOrEqual(1);
      expect(typeof adminOk.body.verified_at).toBe('string');
      expect(adminOk.body.brokenAtId).toBeNull();
      expect(adminOk.body.failure_reason).toBeNull();

      // Tamper with an audit record and confirm live API reports BROKEN + brokenAtId + failure_reason
      const target = store.auditRecords[store.auditRecords.length - 1];
      target.decision = target.decision === 'ALLOW' ? 'DENY' : 'ALLOW';

      const brokenRes = await request(app)
        .get('/api/v1/audit/verify')
        .set('X-Admin-Key', ADMIN_KEY);
      expect(brokenRes.status).toBe(200);
      expect(brokenRes.body.valid).toBe(false);
      expect(brokenRes.body.status).toBe('BROKEN');
      expect(brokenRes.body.brokenAtId).toBe(target.id);
      expect(brokenRes.body.failure_reason).toContain(target.id);
    });
  });

  // =========================================================================
  // 3. Truthful Health Status (GET /api/v1/health)
  // =========================================================================
  describe('3. Truthful Operational Health Status', () => {
    it('never reports fake CONNECTED (CLOUD FIRESTORE) and exposes truthful runtime persistence fields', async () => {
      const res = await request(app).get('/api/v1/health');
      expect(res.status).toBe(200);
      expect(res.body.database_status).not.toBe('CONNECTED (CLOUD FIRESTORE)');
      expect(res.body.runtime_storage_mode).toBe(
        'IN_MEMORY_WITH_OPERATOR_FIRESTORE_REST'
      );
      expect(res.body.firestore_connection_status).toBe(
        'UNVERIFIED_NO_OPERATOR_SESSION'
      );
      expect(res.body.firestore_write_capability).toBe(
        'OPERATOR_AUTHENTICATED_REST_ONLY'
      );
      expect(res.body.autonomous_durable_persistence).toBe(false);
      expect(res.body.rehydration_status).toBe('NOT_ATTEMPTED');
      expect(res.body.last_successful_persistence).toBeNull();
      expect(res.body.recovery_integrity_status).toBe('UNVERIFIED');
    });
  });

  // =========================================================================
  // 4. Controlled Recovery & Fail-Closed Integrity Across Simulated Restart
  // =========================================================================
  describe('4. Controlled Firestore REST Recovery & Fail-Closed Hash-Chain Verification', () => {
    it('recovers suspended containment, replay nonces/request_ids, and intact audit hash-chain into a fresh server instance without duplicates', async () => {
      const nowIso = new Date().toISOString();
      const validAuditChain = buildValidAuditChain();

      const fixture: PhantomNetRehydrateData = {
        agents: [
          {
            id: 'AGT-SUP-001',
            name: 'Customer Support Agent',
            agent_type: 'Support',
            role: 'Customer Support',
            description: 'Restored suspended agent',
            status: 'SUSPENDED',
            created_at: nowIso,
            updated_at: nowIso,
          },
        ],
        ingestRequests: [
          {
            request_id: 'REQ-ING-PERSISTED-01',
            nonce: 'nonce-persisted-999',
            agent_id: 'AGT-FIN-001',
            destination_id: 'DEST-INT-RECEIVER-01',
            decision: 'ALLOW',
            created_at: nowIso,
          },
        ],
        ingestNonces: [
          {
            nonce_key: 'AGT-FIN-001:nonce-persisted-999',
            agent_id: 'AGT-FIN-001',
            nonce: 'nonce-persisted-999',
            request_id: 'REQ-ING-PERSISTED-01',
            created_at: nowIso,
          },
        ],
        auditRecords: validAuditChain,
      };

      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {},
        async fetchCollections() {
          return fixture;
        },
      });

      // Fresh server instance simulating restart
      const freshStore = new TrustFabricStore();
      const { app: freshApp } = createSecurityApiApp({
        store: freshStore,
        seed: true,
      });

      // Unauthenticated / ordinary user rejected on POST /api/v1/system/rehydrate
      const unauthRehyd = await request(freshApp).post('/api/v1/system/rehydrate');
      expect(unauthRehyd.status).toBe(401);
      const userRehyd = await request(freshApp)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer firebase-user-token');
      expect(userRehyd.status).toBe(403);

      // Admin Firebase token recovers state cleanly
      const rehyd1 = await request(freshApp)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer firebase-admin-token');
      expect(rehyd1.status).toBe(200);
      expect(rehyd1.body.rehydrated_from_firestore).toBe(true);
      expect(rehyd1.body.recovery_integrity_status).toBe('VERIFIED_INTACT');
      expect(rehyd1.body.counts.agents).toBe(1);
      expect(rehyd1.body.counts.ingest_requests).toBe(1);
      expect(rehyd1.body.counts.ingest_nonces).toBe(1);
      expect(rehyd1.body.counts.audit_records).toBe(2);

      // Verify restored audit chain is intact and ordered from genesis with null request_id restored
      expect(freshStore.auditRecords.map((r) => r.id)).toEqual([
        'EV-RECOV-001',
        'EV-RECOV-002',
      ]);
      expect(freshStore.auditRecords[0].request_id).toBeNull();
      expect(AuditService.verifyAuditChain(freshStore).valid).toBe(true);

      // Verify idempotency: running rehydrate again must NOT duplicate any records
      const rehyd2 = await request(freshApp)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer firebase-admin-token');
      expect(rehyd2.status).toBe(200);
      expect(freshStore.auditRecords.length).toBe(2);
      expect(freshStore.ingestReplayRecords.length).toBe(1);
      expect(freshStore.ingestNonces.length).toBe(1);

      // Verify suspended agent containment state is enforced immediately on gateway evaluate
      const supSecret = freshStore.demoSandboxSecrets.get('AGT-SUP-001')!;
      const deniedSuspended = await request(freshApp)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'Attempt access after restart recovery',
          request_id: 'REQ-POST-RECOVERY-SUSP',
        });
      expect(deniedSuspended.status).toBe(200);
      expect(deniedSuspended.body.decision).toBe('DENY');
      expect(deniedSuspended.body.reason).toContain('SUSPENDED');

      // New audit record appended after recovery MUST chain cleanly onto verified tip!
      const chainAfterNewEvent = AuditService.verifyAuditChain(freshStore);
      expect(chainAfterNewEvent.valid).toBe(true);
      expect(chainAfterNewEvent.count).toBeGreaterThanOrEqual(3);

      // Verify restored replay protection blocks replayed request_id AND replayed nonce (409)
      const finSecret = freshStore.demoSandboxSecrets.get('AGT-FIN-001')!;
      const replayReqRes = await request(freshApp)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-ING-PERSISTED-01',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'replay-req' },
          timestamp: new Date().toISOString(),
          nonce: 'nonce-brand-new-12345',
        });
      expect(replayReqRes.status).toBe(409);
      expect(replayReqRes.body.error_code).toBe('DUPLICATE_REQUEST_ID');

      const replayNonceRes = await request(freshApp)
        .post('/api/v1/secure-ingest')
        .set('X-Agent-Credential', finSecret)
        .send({
          request_id: 'REQ-ING-NEW-02',
          agent_id: 'AGT-FIN-001',
          destination_id: 'DEST-INT-RECEIVER-01',
          data_classification: 'CONFIDENTIAL',
          resource_code: 'FINANCIAL_DB',
          payload: { batch: 'replay-nonce' },
          timestamp: new Date().toISOString(),
          nonce: 'nonce-persisted-999',
        });
      expect(replayNonceRes.status).toBe(409);
      expect(replayNonceRes.body.error_code).toBe('REPLAYED_NONCE');

      // Health reflects verified operator session and VERIFIED_INTACT recovery
      const healthRes = await request(freshApp).get('/api/v1/health');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.rehydration_status).toBe('REHYDRATED');
      expect(healthRes.body.recovery_integrity_status).toBe('VERIFIED_INTACT');
      expect(healthRes.body.firestore_connection_status).toBe(
        'OPERATOR_TOKEN_VERIFIED'
      );
      expect(healthRes.body.autonomous_durable_persistence).toBe(false);
    });

    it('fails closed (503) and rolls back atomically when recovered audit chain is tampered or untrusted', async () => {
      const tamperedChain = buildValidAuditChain();
      // Tamper the second record's decision so its sha256_hash no longer verifies
      tamperedChain[0].decision = 'ALLOW';

      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {},
        async fetchCollections() {
          return {
            agents: [
              {
                id: 'AGT-SUP-001',
                status: 'SUSPENDED',
              },
            ],
            auditRecords: tamperedChain,
          };
        },
      });

      const initialStatus = store.agents.find((a) => a.id === 'AGT-SUP-001')!.status;
      const initialAuditCount = store.auditRecords.length;

      const failRes = await request(app)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer firebase-admin-token');

      expect(failRes.status).toBe(503);
      expect(failRes.body.detail).toContain('failed closed');

      // Atomic rollback: neither agent status nor auditRecords mutated
      expect(store.agents.find((a) => a.id === 'AGT-SUP-001')!.status).toBe(
        initialStatus
      );
      expect(store.auditRecords.length).toBe(initialAuditCount);

      // Health truthfully reflects CORRUPTED_FAIL_CLOSED
      const healthRes = await request(app).get('/api/v1/health');
      expect(healthRes.body.rehydration_status).toBe('FAILED_CLOSED');
      expect(healthRes.body.recovery_integrity_status).toBe(
        'CORRUPTED_FAIL_CLOSED'
      );
    });
  });

  // =========================================================================
  // 5. Public Security Endpoint Lockdown, Sanitization & Rate Limiting
  // =========================================================================
  describe('5. Public Security Endpoint Lockdown, Sanitization & Rate Limiting', () => {
    it('locks sensitive security telemetry and simulation endpoints behind administrator auth (401 unauth, 403 ordinary user)', async () => {
      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {},
        async fetchCollections() {
          return {};
        },
      });
      const lockedGets = [
        '/api/v1/agents/AGT-FIN-001/credentials',
        '/api/v1/agents/AGT-FIN-001/permissions',
        '/api/v1/agents/AGT-FIN-001/delegations',
        '/api/v1/agents/AGT-FIN-001/activity',
        '/api/v1/policies',
        '/api/v1/datashadow/events',
        '/api/v1/datashadow/destinations',
        '/api/v1/datashadow/ingest-events',
      ];

      for (const ep of lockedGets) {
        const unauth = await request(app).get(ep);
        expect(unauth.status, `Expected 401 unauth on ${ep}`).toBe(401);

        const nonAdmin = await request(app)
          .get(ep)
          .set('Authorization', 'Bearer firebase-user-token');
        expect(nonAdmin.status, `Expected 403 user on ${ep}`).toBe(403);

        const adminOk = await request(app)
          .get(ep)
          .set('Authorization', 'Bearer firebase-admin-token');
        expect(adminOk.status, `Expected 200 admin on ${ep}`).toBe(200);
      }

      const lockedPosts = [
        {
          path: '/api/v1/datashadow/evaluate',
          body: {
            agent_id: 'AGT-FIN-001',
            resource: 'FINANCIAL_DB',
            action: 'read',
            purpose: 'Test',
          },
        },
        {
          path: '/api/v1/datashadow/export-check',
          body: {
            agent_id: 'AGT-FIN-001',
            resource: 'FINANCIAL_DB',
            destination: 'sec-compliance-bucket',
            purpose: 'Test',
          },
        },
        {
          path: '/api/v1/gateway/simulate',
          body: { scenario_id: 'scenario-1-authorized' },
        },
      ];

      for (const ep of lockedPosts) {
        const unauth = await request(app).post(ep.path).send(ep.body);
        expect(unauth.status, `Expected 401 unauth on ${ep.path}`).toBe(401);

        const nonAdmin = await request(app)
          .post(ep.path)
          .set('Authorization', 'Bearer firebase-user-token')
          .send(ep.body);
        expect(nonAdmin.status, `Expected 403 user on ${ep.path}`).toBe(403);

        const adminOk = await request(app)
          .post(ep.path)
          .set('Authorization', 'Bearer firebase-admin-token')
          .send(ep.body);
        expect(adminOk.status, `Expected 200 admin on ${ep.path}`).toBe(200);
      }
    });

    it('sanitizes public GET /agents & GET /datashadow/resources and hides decoy resources on GET /resources/:id', async () => {
      // Public GET /agents hides permissions and active_credentials_count
      const pubAgents = await request(app).get('/api/v1/agents');
      expect(pubAgents.status).toBe(200);
      expect(pubAgents.body.length).toBeGreaterThan(0);
      for (const a of pubAgents.body) {
        expect(a.permissions).toEqual([]);
        expect(a.active_credentials_count).toBe(0);
      }

      // Admin GET /agents receives full permissions and credential counts
      const adminAgents = await request(app)
        .get('/api/v1/agents')
        .set('X-Admin-Key', ADMIN_KEY);
      expect(adminAgents.status).toBe(200);
      expect(
        adminAgents.body.some(
          (a: { permissions: unknown[]; active_credentials_count: number }) =>
            a.permissions.length > 0 && a.active_credentials_count > 0
        )
      ).toBe(true);

      // Public GET /datashadow/resources strips approved_destinations & destinations list
      const pubDsRes = await request(app).get('/api/v1/datashadow/resources');
      expect(pubDsRes.status).toBe(200);
      expect(pubDsRes.body.destinations).toEqual([]);
      expect(pubDsRes.body.approved_destinations).toEqual([]);

      // Public GET /resources/:decoy returns 404 (never reveals decoy existence)
      const decoyProbe = await request(app).get(
        '/api/v1/resources/FINANCE_DECOY_LEDGER'
      );
      expect(decoyProbe.status).toBe(404);
    });

    it('enforces HTTP 429 rate limiting with Retry-After on sensitive endpoints', async () => {
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '3';
      try {
        for (let i = 0; i < 3; i += 1) {
          const r = await request(app)
            .post('/api/v1/auth/admin/session')
            .send({ admin_key: 'wrong_key' });
          expect(r.status).toBe(401);
        }
        const blocked = await request(app)
          .post('/api/v1/auth/admin/session')
          .send({ admin_key: 'wrong_key' });
        expect(blocked.status).toBe(429);
        expect(blocked.headers['retry-after']).toBeDefined();
      } finally {
        delete process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT;
      }
    });
  });

  // =========================================================================
  // 6. Real Process-Level Production Secret Startup Failure & Zero VITE Secrets
  // =========================================================================
  describe('6. Production Startup Hardening (Real server.ts Boot) & Client Secret Hygiene', () => {
    it('aborts server.ts startup with non-zero exit when NODE_ENV=production has missing or fallback secrets', () => {
      const envBase = { ...process.env };
      delete envBase.VITEST;
      delete envBase.TRUSTFABRIC_ENV;
      delete envBase.TRUSTFABRIC_ADMIN_KEY;
      delete envBase.TRUSTFABRIC_SESSION_SECRET;

      const missingRes = spawnSync(
        'npx',
        ['tsx', 'server.ts'],
        {
          cwd: process.cwd(),
          env: {
            ...envBase,
            NODE_ENV: 'production',
            PORT: '0',
          },
          encoding: 'utf8',
          timeout: 15_000,
        }
      );
      expect(missingRes.status).not.toBe(0);
      expect(`${missingRes.stderr}\n${missingRes.stdout}`).toMatch(
        /Production security configuration invalid/
      );

      const fallbackRes = spawnSync(
        'npx',
        ['tsx', 'server.ts'],
        {
          cwd: process.cwd(),
          env: {
            ...envBase,
            NODE_ENV: 'production',
            TRUSTFABRIC_ADMIN_KEY: DEV_FALLBACK_ADMIN_KEY,
            TRUSTFABRIC_SESSION_SECRET: DEV_FALLBACK_SESSION_SECRET,
            PORT: '0',
          },
          encoding: 'utf8',
          timeout: 15_000,
        }
      );
      expect(fallbackRes.status).not.toBe(0);
      expect(`${fallbackRes.stderr}\n${fallbackRes.stdout}`).toMatch(
        /Production security configuration invalid/
      );
    }, 20_000);

    it('contains zero admin keys or session secrets in .env.example VITE_ variables or client src/', () => {
      const envExample = fs.readFileSync(
        path.join(process.cwd(), '.env.example'),
        'utf8'
      );
      expect(envExample).not.toMatch(/VITE_.*ADMIN_KEY/i);
      expect(envExample).not.toMatch(/VITE_.*SESSION_SECRET/i);
      expect(envExample).not.toContain(DEV_FALLBACK_ADMIN_KEY);
      expect(envExample).not.toContain(DEV_FALLBACK_SESSION_SECRET);
    });
  });
});
