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
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import {
  setPhantomNetRestTransportForTests,
  type PhantomNetMutationBundle,
  type PhantomNetRehydrateData,
} from '../server/services/phantomNetPersistence.ts';
import { TrustFabricStore } from '../server/store.ts';

const BOOTSTRAP_ADMIN_EMAIL = 'superadmin@trustfabric.test';
const ORIGINAL_ENV = {
  NODE_ENV: process.env.NODE_ENV,
  TRUSTFABRIC_ENV: process.env.TRUSTFABRIC_ENV,
  TRUSTFABRIC_ADMIN_KEY: process.env.TRUSTFABRIC_ADMIN_KEY,
  TRUSTFABRIC_SESSION_SECRET: process.env.TRUSTFABRIC_SESSION_SECRET,
};

function restoreEnv() {
  for (const [key, val] of Object.entries(ORIGINAL_ENV)) {
    if (val === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = val;
    }
  }
}

describe('TRUSTFABRIC Phase 5.1 — Security Hardening, Firestore Persistence & Governance', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    restoreEnv();
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED = 'true';
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL = BOOTSTRAP_ADMIN_EMAIL;
    resetRateLimitersForTests();
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'firebase-bootstrap-admin') {
        return {
          uid: 'uid-bootstrap-admin',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'firebase-bootstrap-uppercase') {
        return {
          uid: 'uid-bootstrap-upper',
          email: 'SUPERADMIN@TRUSTFABRIC.TEST',
          email_verified: true,
        };
      }
      if (token === 'firebase-secondary-admin') {
        return {
          uid: 'uid-secondary-admin',
          email: 'sec-admin-2@example.com',
          email_verified: true,
        };
      }
      if (token === 'firebase-ordinary-user') {
        return {
          uid: 'uid-ordinary-user',
          email: 'observer@example.com',
          email_verified: true,
        };
      }
      if (token === 'firebase-unverified-bootstrap') {
        return {
          uid: 'uid-unverified',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: false,
        };
      }
      throw new Error('Invalid test Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) => {
      if (uid === 'uid-secondary-admin') return 'admin';
      if (uid === 'uid-ordinary-user') return 'user';
      return null;
    });
    setPhantomNetRestTransportForTests(null);
  });

  afterEach(() => {
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED;
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL;
    restoreEnv();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setPhantomNetRestTransportForTests(null);
  });

  // =========================================================================
  // FINDING 1 — Durable PHANTOMNET Persistence & Honest Reporting
  // =========================================================================
  describe('Finding 1 — Durable PHANTOMNET Firestore REST Persistence & Fail-Closed Rollback', () => {
    it('commits PHANTOMNET mutation bundle transactionally when verified Firebase Admin token is supplied', async () => {
      const committedBundles: PhantomNetMutationBundle[] = [];
      setPhantomNetRestTransportForTests({
        async commitMutationBundle(bundle) {
          committedBundles.push(bundle);
        },
        async fetchCollections() {
          return {};
        },
      });

      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .set('X-Firebase-Id-Token', 'firebase-bootstrap-admin')
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Trigger decoy under verified operator persistence',
          request_id: 'REQ-P51-FS-01',
        });

      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('DENY');
      expect(res.body.persisted_to_firestore).toBe(true);
      expect(res.body.persistence_mode).toBe('FIRESTORE_REST');
      expect(committedBundles.length).toBe(1);
      expect(committedBundles[0].ownerUid).toBe('uid-bootstrap-admin');
      expect(committedBundles[0].newThreatEvents.length).toBe(1);
      expect(committedBundles[0].changedIncidents.length).toBe(1);
      expect(committedBundles[0].changedAlerts.length).toBe(1);
      expect(committedBundles[0].changedRiskScores.length).toBe(1);

      const healthRes = await request(app).get('/api/v1/phantomnet/health');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.persistence_mode).toBe('FIRESTORE_REST');
      expect(healthRes.body.firestore_durable_autonomous_enabled).toBe(false);
      expect(healthRes.body.operator_token_firestore_rest_supported).toBe(true);
      expect(healthRes.body.last_firestore_commit_at).toBeTruthy();
    });

    it('honestly reports IN_MEMORY_ONLY for unauthenticated autonomous agent requests and does not mistake agent Bearer token for Firebase token', async () => {
      let commitCalls = 0;
      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {
          commitCalls += 1;
        },
        async fetchCollections() {
          return {};
        },
      });

      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('Authorization', `Bearer ${supSecret}`)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Autonomous decoy access without Firebase operator token',
          request_id: 'REQ-P51-AUTON-01',
        });

      expect(res.status).toBe(200);
      expect(res.body.persisted_to_firestore).toBe(false);
      expect(res.body.persistence_mode).toBe('IN_MEMORY_ONLY');
      expect(commitCalls).toBe(0);

      const healthRes = await request(app).get('/api/v1/phantomnet/health');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.persistence_mode).toBe('IN_MEMORY_ONLY');
      expect(healthRes.body.last_firestore_commit_at).toBeNull();
    });

    it('fails closed with HTTP 503 and rolls back in-memory mutations when X-Require-Durable-Persistence is true without Firebase Admin token or when Firestore commit fails', async () => {
      const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
      const eventsBefore = store.phantomThreatEvents.length;
      const incidentsBefore = store.phantomIncidents.length;
      const decoyHitsBefore = store.decoys.find(
        (d) => d.resource_code === 'FINANCE_DECOY_LEDGER'
      )!.hit_count;

      // Case A: X-Require-Durable-Persistence: true without Firebase Admin token
      const noTokenRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .set('X-Require-Durable-Persistence', 'true')
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCE_DECOY_LEDGER',
          action: 'read',
          purpose: 'Require durable persistence without operator token',
          request_id: 'REQ-P51-FAILCLOSED-01',
        });

      expect(noTokenRes.status).toBe(503);
      expect(store.phantomThreatEvents.length).toBe(eventsBefore);
      expect(store.phantomIncidents.length).toBe(incidentsBefore);
      expect(
        store.decoys.find((d) => d.resource_code === 'FINANCE_DECOY_LEDGER')!
          .hit_count
      ).toBe(decoyHitsBefore);

      // Case B: Firestore REST commit error rolls back admin mutation completely
      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {
          throw new Error('Simulated Firestore REST outage');
        },
        async fetchCollections() {
          return {};
        },
      });

      const decoysBefore = store.decoys.length;
      const decoyCreateRes = await request(app)
        .post('/api/v1/phantomnet/decoys')
        .set('Authorization', 'Bearer firebase-bootstrap-admin')
        .set('X-Require-Durable-Persistence', 'true')
        .send({
          decoy_name: 'Rollback Canary',
          decoy_type: 'DECOY_DATABASE',
          resource_code: 'ROLLBACK_CANARY_DB',
          classification: 'CONFIDENTIAL',
          description: 'Must roll back on commit failure',
          visibility_scope: 'internal',
        });

      expect(decoyCreateRes.status).toBe(503);
      expect(store.decoys.length).toBe(decoysBefore);
      expect(
        store.decoys.some((d) => d.resource_code === 'ROLLBACK_CANARY_DB')
      ).toBe(false);
    });

    it('rehydrates decoys, events, incidents, alerts, containment actions, config, and recomputes risk scores into a fresh store via POST /api/v1/phantomnet/rehydrate', async () => {
      const nowIso = new Date().toISOString();
      const persistedFixture: PhantomNetRehydrateData = {
        decoys: [
          {
            decoy_id: 'DCY-CUSTOM-REHYD',
            decoy_name: 'Rehydrated Keystore Canary',
            decoy_type: 'DECOY_CREDENTIALS',
            resource_code: 'REHYDRATED_KEYSTORE_CANARY',
            classification: 'CONFIDENTIAL',
            description: 'Persisted in Firestore across restart',
            status: 'ACTIVE',
            visibility_scope: 'internal',
            detection_rule_id: 'POL-DECOY-99',
            hit_count: 1,
            created_by: BOOTSTRAP_ADMIN_EMAIL,
            created_at: nowIso,
            updated_at: nowIso,
          },
        ],
        threatEvents: [
          {
            event_id: 'THREAT-REHYD-01',
            source_event_id: 'SRC-REHYD-01',
            request_id: 'REQ-REHYD-01',
            agent_id: 'AGT-SUP-001',
            agent_name: 'Customer Support Agent',
            signal_type: 'DECOY_RESOURCE_ACCESS',
            source_module: 'PHANTOMNET',
            resource_code: 'REHYDRATED_KEYSTORE_CANARY',
            raw_severity: 'CRITICAL',
            base_weight: 45,
            title: 'Decoy Canary Probed',
            description: 'Restored threat event from Firestore',
            metadata: {},
            is_demo_data: false,
            created_at: nowIso,
          },
        ],
        incidents: [
          {
            incident_id: 'INC-REHYD-01',
            agent_id: 'AGT-SUP-001',
            agent_name: 'Customer Support Agent',
            incident_type: 'DECOY_RESOURCE_ACCESS',
            title: 'Restored Decoy Incident',
            description: 'Restored from Firestore REST',
            severity: 'CRITICAL',
            threat_score: 45,
            related_event_ids: ['THREAT-REHYD-01'],
            related_request_ids: ['REQ-REHYD-01'],
            status: 'INVESTIGATING',
            containment_status: 'RECOMMENDED',
            assigned_to: BOOTSTRAP_ADMIN_EMAIL,
            resolution_notes: 'Investigating restored event',
            score_explanation: 'Restored decoy signal +45',
            is_demo_data: false,
            created_at: nowIso,
            updated_at: nowIso,
          },
        ],
        alerts: [
          {
            alert_id: 'ALT-REHYD-01',
            incident_id: 'INC-REHYD-01',
            agent_id: 'AGT-SUP-001',
            agent_name: 'Customer Support Agent',
            severity: 'CRITICAL',
            alert_type: 'DECOY_ACCESS',
            message: 'Restored critical decoy alert',
            acknowledged: true,
            acknowledged_by: BOOTSTRAP_ADMIN_EMAIL,
            acknowledged_at: nowIso,
            created_at: nowIso,
            updated_at: nowIso,
          },
        ],
        containmentActions: [
          {
            action_id: 'CNT-REHYD-01',
            incident_id: 'INC-REHYD-01',
            agent_id: 'AGT-SUP-001',
            action_type: 'CONTAIN',
            mode: 'MANUAL',
            reason: 'Restored containment history',
            revoke_credentials: false,
            resulting_agent_status: 'SUSPENDED',
            expires_at: null,
            executed_by: BOOTSTRAP_ADMIN_EMAIL,
            created_at: nowIso,
          },
        ],
        scoringConfig: {
          config_id: 'default',
          window_minutes: 90,
          decay_half_life_minutes: 45,
          frequency_threshold_per_minute: 12,
          auto_contain_on_decoy: true,
          auto_contain_on_bypass: false,
          auto_contain_critical_threshold: 85,
          default_containment_duration_minutes: 60,
          updated_by: BOOTSTRAP_ADMIN_EMAIL,
          updated_at: nowIso,
        },
      };

      setPhantomNetRestTransportForTests({
        async commitMutationBundle() {},
        async fetchCollections() {
          return persistedFixture;
        },
      });

      // Local HMAC token cannot query Firestore REST -> fails closed 503
      const hmacSessionRes = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: DEV_FALLBACK_ADMIN_KEY });
      expect(hmacSessionRes.status).toBe(200);
      const hmacFailRes = await request(app)
        .post('/api/v1/phantomnet/rehydrate')
        .set('Authorization', `Bearer ${hmacSessionRes.body.token}`);
      expect(hmacFailRes.status).toBe(503);

      // Verified Firebase Admin token restores cleanly
      const rehydrateRes = await request(app)
        .post('/api/v1/phantomnet/rehydrate')
        .set('Authorization', 'Bearer firebase-bootstrap-admin');

      expect(rehydrateRes.status).toBe(200);
      expect(rehydrateRes.body.rehydrated_from_firestore).toBe(true);
      expect(rehydrateRes.body.persistence_mode).toBe('FIRESTORE_REST');
      expect(rehydrateRes.body.counts.decoys).toBe(1);
      expect(rehydrateRes.body.counts.threat_events).toBe(1);
      expect(rehydrateRes.body.counts.incidents).toBe(1);
      expect(rehydrateRes.body.counts.alerts).toBe(1);
      expect(rehydrateRes.body.counts.containment_actions).toBe(1);
      expect(rehydrateRes.body.counts.scoring_config_loaded).toBe(true);

      expect(store.phantomScoringConfig.window_minutes).toBe(90);
      expect(store.phantomContainmentPolicy.auto_contain_on_decoy).toBe(true);
      expect(store.phantomContainmentPolicy.auto_contain_critical_threshold).toBe(
        85
      );
      const risk = store.phantomRiskScores.find(
        (r) => r.agent_id === 'AGT-SUP-001'
      );
      expect(risk).toBeDefined();
      expect(risk!.score).toBe(45);
      expect(risk!.severity).toBe('CRITICAL');
      expect(
        store.decoys.find((d) => d.decoy_id === 'DCY-CUSTOM-REHYD')?.hit_count
      ).toBe(1);
    });
  });

  // =========================================================================
  // FINDING 2 — Authenticated Audit Feed
  // =========================================================================
  describe('Finding 2 — Administrator-Authenticated Audit Feed', () => {
    it('rejects unauthenticated (401) and ordinary user (403) requests to GET /api/v1/audit/records', async () => {
      const unauth = await request(app).get('/api/v1/audit/records');
      expect(unauth.status).toBe(401);

      const userRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer firebase-ordinary-user');
      expect(userRes.status).toBe(403);
    });

    it('allows bootstrapped admin, secondary /users/{uid} admin, and valid HMAC session admin to read GET /api/v1/audit/records', async () => {
      const bootstrapRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer firebase-bootstrap-admin');
      expect(bootstrapRes.status).toBe(200);
      expect(Array.isArray(bootstrapRes.body)).toBe(true);

      const secondaryRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer firebase-secondary-admin');
      expect(secondaryRes.status).toBe(200);

      const sessionRes = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: DEV_FALLBACK_ADMIN_KEY });
      const hmacRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${sessionRes.body.token}`);
      expect(hmacRes.status).toBe(200);
    });
  });

  // =========================================================================
  // FINDING 3 — Administrator Identity Consistency
  // =========================================================================
  describe('Finding 3 — Administrator Identity Consistency (Case-Insensitive Bootstrap & /users/{uid} Promotion)', () => {
    it('normalizes mixed-case bootstrapped email and recognizes promoted /users/{uid} admins consistently across /auth/me and admin endpoints', async () => {
      const upperMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer firebase-bootstrap-uppercase');
      expect(upperMe.status).toBe(200);
      expect(upperMe.body.role).toBe('admin');

      const secondaryMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer firebase-secondary-admin');
      expect(secondaryMe.status).toBe(200);
      expect(secondaryMe.body.role).toBe('admin');

      const secondaryDecoys = await request(app)
        .get('/api/v1/phantomnet/decoys')
        .set('Authorization', 'Bearer firebase-secondary-admin');
      expect(secondaryDecoys.status).toBe(200);

      const ordinaryMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer firebase-ordinary-user');
      expect(ordinaryMe.status).toBe(200);
      expect(ordinaryMe.body.role).toBe('user');

      const ordinaryDenied = await request(app)
        .get('/api/v1/phantomnet/decoys')
        .set('Authorization', 'Bearer firebase-ordinary-user');
      expect(ordinaryDenied.status).toBe(403);

      const unverifiedDenied = await request(app)
        .get('/api/v1/phantomnet/decoys')
        .set('Authorization', 'Bearer firebase-unverified-bootstrap');
      expect(unverifiedDenied.status).toBe(403);
    });

    it('fails closed when Firestore /users/{uid} lookup returns mismatched doc uid', async () => {
      const originalAllow = process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS;
      process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS = 'true';
      setUserRoleLookupForTests(null);

      const originalFetch = globalThis.fetch;
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            fields: {
              uid: { stringValue: 'uid-spoofed-mismatch' },
              role: { stringValue: 'admin' },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )) as typeof fetch;

      try {
        const res = await request(app)
          .get('/api/v1/phantomnet/decoys')
          .set('Authorization', 'Bearer firebase-secondary-admin');
        expect(res.status).toBe(403);
      } finally {
        globalThis.fetch = originalFetch;
        if (originalAllow === undefined) {
          delete process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS;
        } else {
          process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS = originalAllow;
        }
      }
    });
  });

  // =========================================================================
  // FINDING 4 — Production Secret Fallbacks
  // =========================================================================
  describe('Finding 4 — Fail-Closed Production Secret Governance', () => {
    it('throws on startup if NODE_ENV=production or TRUSTFABRIC_ENV=production uses missing, fallback, weak, or identical secrets', () => {
      process.env.NODE_ENV = 'production';
      delete process.env.TRUSTFABRIC_ADMIN_KEY;
      delete process.env.TRUSTFABRIC_SESSION_SECRET;
      expect(() =>
        createSecurityApiApp({ store: new TrustFabricStore(), seed: false })
      ).toThrow(/Production security configuration invalid/);

      process.env.TRUSTFABRIC_ADMIN_KEY = DEV_FALLBACK_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = DEV_FALLBACK_SESSION_SECRET;
      expect(() =>
        createSecurityApiApp({ store: new TrustFabricStore(), seed: false })
      ).toThrow(/Production security configuration invalid/);

      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'short';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'short_secret';
      expect(() =>
        createSecurityApiApp({ store: new TrustFabricStore(), seed: false })
      ).toThrow(/Production security configuration invalid/);

      const identicalStrong = 'prod_strong_identical_secret_value_1234567890';
      process.env.TRUSTFABRIC_ADMIN_KEY = identicalStrong;
      process.env.TRUSTFABRIC_SESSION_SECRET = identicalStrong;
      expect(() =>
        createSecurityApiApp({ store: new TrustFabricStore(), seed: false })
      ).toThrow(/must be distinct/);
    });

    it('allows production startup with strong distinct secrets, disables shared keys/HMAC sessions in production, accepts verified Firebase admin tokens, and returns 503 without leaking secrets if runtime env degrades', async () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY =
        'prod_tf_admin_key_9f8e7d6c5b4a3210_verified';
      process.env.TRUSTFABRIC_SESSION_SECRET =
        'prod_tf_session_secret_0123456789abcdef_verified_entropy';

      const prodApp = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
      }).app;

      // Stage 1 hardening: local HMAC session issuance & X-Admin-Key are disabled in production
      const sessionBlocked = await request(prodApp)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: process.env.TRUSTFABRIC_ADMIN_KEY });
      expect(sessionBlocked.status).toBe(403);

      const fallbackKeyRejected = await request(prodApp)
        .get('/api/v1/audit/records')
        .set('X-Admin-Key', DEV_FALLBACK_ADMIN_KEY);
      expect(fallbackKeyRejected.status).toBe(401);

      const strongKeyRejected = await request(prodApp)
        .get('/api/v1/audit/records')
        .set('X-Admin-Key', process.env.TRUSTFABRIC_ADMIN_KEY);
      expect(strongKeyRejected.status).toBe(401);

      // Verified Firebase administrator token succeeds in production
      const firebaseAdminOk = await request(prodApp)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer firebase-bootstrap-admin');
      expect(firebaseAdminOk.status).toBe(200);

      // Simulate runtime invalid secret in production -> 503 without secret disclosure
      process.env.TRUSTFABRIC_ADMIN_KEY = DEV_FALLBACK_ADMIN_KEY;
      const failClosedSession = await request(prodApp)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: DEV_FALLBACK_ADMIN_KEY });
      expect(failClosedSession.status).toBe(503);
      expect(JSON.stringify(failClosedSession.body)).not.toContain(
        DEV_FALLBACK_ADMIN_KEY
      );
    });
  });
});
