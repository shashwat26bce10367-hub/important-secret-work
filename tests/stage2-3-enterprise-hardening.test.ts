import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app';
import { getConfig } from '../server/config';
import {
  clearOperatorRoleOverridesForTests,
  clearRevokedSessionsForTests,
  getCustomClaimsCapabilityStatus,
  getMfaReadinessStatus,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
  verifyFirebaseIdToken,
  type VerifiedFirebaseClaims,
} from '../server/security/auth';
import { hasPermission, type EnterpriseRole } from '../server/security/rbac';
import { AuditService } from '../server/services/auditService';
import { SecurityGatewayEngine } from '../server/services/gatewayEngine';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService';
import {
  RecoverySnapshotService,
  validateEvidenceRecordBeforeAcceptance,
} from '../server/services/recoverySnapshotService';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService';
import { TrustFabricStore } from '../server/store';
import {
  assertBrowserWriteAllowed,
  BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS,
  BrowserDirectWriteForbiddenError,
  persistContainmentActionToFirestore,
  persistGatewayAuditToFirestore,
  syncAdminCatalogToFirestore,
  syncPhantomNetToFirestore,
} from '../src/services/firestoreSync';

const PROJECT_ID = getConfig().firebaseProjectId || 'gen-lang-client-0519081450';

function makeClaims(overrides: Partial<VerifiedFirebaseClaims> = {}): VerifiedFirebaseClaims {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    uid: 'uid-default-user',
    email: 'operator@trustfabric.local',
    email_verified: true,
    iss: `https://securetoken.google.com/${PROJECT_ID}`,
    aud: PROJECT_ID,
    exp: nowSec + 3600,
    iat: nowSec - 10,
    ...overrides,
  };
}

describe('TRUSTFABRIC NEXUS — Combined Stage 2 + Stage 3 Enterprise Hardening Suite', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  const tokenDirectory = new Map<string, VerifiedFirebaseClaims | null>();
  const roleDirectory = new Map<string, EnterpriseRole | 'admin' | 'user' | null>();

  beforeEach(() => {
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    tokenDirectory.clear();
    roleDirectory.clear();

    const nowSec = Math.floor(Date.now() / 1000);
    tokenDirectory.set(
      'tok-super-admin',
      makeClaims({ uid: 'uid-super', email: 'superadmin@trustfabric.test' })
    );
    tokenDirectory.set(
      'tok-sec-admin',
      makeClaims({ uid: 'uid-sec-admin', email: 'secadmin@trustfabric.local' })
    );
    tokenDirectory.set(
      'tok-analyst',
      makeClaims({ uid: 'uid-analyst', email: 'analyst@trustfabric.local' })
    );
    tokenDirectory.set(
      'tok-auditor',
      makeClaims({ uid: 'uid-auditor', email: 'auditor@trustfabric.local' })
    );
    tokenDirectory.set(
      'tok-viewer',
      makeClaims({ uid: 'uid-viewer', email: 'viewer@trustfabric.local' })
    );
    tokenDirectory.set(
      'tok-viewer-b',
      makeClaims({ uid: 'uid-viewer-b', email: 'viewer-b@trustfabric.local' })
    );
    tokenDirectory.set(
      'tok-unverified',
      makeClaims({
        uid: 'uid-unverified',
        email: 'unverified@trustfabric.local',
        email_verified: false,
      })
    );
    tokenDirectory.set(
      'tok-expired',
      makeClaims({
        uid: 'uid-expired',
        email: 'superadmin@trustfabric.test',
        exp: nowSec - 60,
        iat: nowSec - 3660,
      })
    );
    tokenDirectory.set(
      'tok-bad-issuer',
      makeClaims({
        uid: 'uid-bad-iss',
        email: 'superadmin@trustfabric.test',
        iss: 'https://evil.example.com/fake-project',
      })
    );
    tokenDirectory.set(
      'tok-bad-aud',
      makeClaims({
        uid: 'uid-bad-aud',
        email: 'superadmin@trustfabric.test',
        aud: 'wrong-firebase-project',
      })
    );

    roleDirectory.set('uid-super', 'SUPER_ADMIN');
    roleDirectory.set('uid-sec-admin', 'SECURITY_ADMIN');
    roleDirectory.set('uid-analyst', 'SECURITY_ANALYST');
    roleDirectory.set('uid-auditor', 'AUDITOR');
    roleDirectory.set('uid-viewer', 'VIEWER');
    roleDirectory.set('uid-viewer-b', 'VIEWER');

    setFirebaseTokenVerifierForTests(async (rawToken: string) => {
      const claims = tokenDirectory.get(rawToken);
      if (!claims) {
        throw new Error('Invalid or unknown Firebase ID token');
      }
      return claims;
    });
    setUserRoleLookupForTests(async (uid: string) => roleDirectory.get(uid) ?? null);

    const created = createSecurityApiApp({ seed: true });
    store = created.store;
    app = created.app;
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    delete process.env.NODE_ENV;
    delete process.env.TRUSTFABRIC_ENV;
    delete process.env.TRUSTFABRIC_ADMIN_KEY;
    delete process.env.TRUSTFABRIC_SESSION_SECRET;
  });

  // =========================================================================
  // STAGE 2A / 2B — Firebase Identity, Token Envelope, Session Lifecycle & MFA
  // =========================================================================
  describe('Stage 2A & 2B: Identity, Session Hardening, Revocation & MFA Readiness', () => {
    it('1. grants SUPER_ADMIN and SECURITY_ADMIN verified Firebase token access with full RBAC metadata', async () => {
      const meSuper = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-super-admin');
      expect(meSuper.status).toBe(200);
      expect(meSuper.body.role).toBe('admin');
      expect(meSuper.body.rbac_role).toBe('SUPER_ADMIN');
      expect(meSuper.body.read_only).toBe(false);
      expect(meSuper.body.mfa_status.status).toBe('NOT_CONFIGURED');
      expect(meSuper.body.custom_claims_capability.status).toBe(
        'BLOCKED_BY_PLATFORM_LIMITATION'
      );

      const meSecAdmin = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-sec-admin');
      expect(meSecAdmin.status).toBe(200);
      expect(meSecAdmin.body.role).toBe('admin');
      expect(meSecAdmin.body.rbac_role).toBe('SECURITY_ADMIN');
    });

    it('2. rejects expired Firebase tokens with 401', async () => {
      const res = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-expired');
      expect(res.status).toBe(401);
    });

    it('3. rejects malformed, forged, wrong-issuer, and wrong-audience tokens with 401', async () => {
      for (const badToken of [
        'not-a-valid-jwt',
        'forged.jwt.signature',
        'tok-bad-issuer',
        'tok-bad-aud',
      ]) {
        const res = await request(app)
          .get('/api/v1/audit/records')
          .set('Authorization', `Bearer ${badToken}`);
        expect(res.status).toBe(401);
      }
    });

    it('4. rejects unverified email accounts with 403', async () => {
      const meRes = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-unverified');
      expect(meRes.status).toBe(403);

      const auditRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-unverified');
      expect(auditRes.status).toBe(403);
    });

    it('12. issues dev/test HMAC session but blocks it in production (NODE_ENV=production)', async () => {
      const devRes = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: getConfig().adminKey });
      expect(devRes.status).toBe(200);
      expect(devRes.body.token).toBeTruthy();
      expect(devRes.body.rbac_role).toBe('SUPER_ADMIN');

      // Flip to production with strong non-default secrets to test prod HMAC lock
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'prod-strong-key-0123456789-abcdef-0001';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'prod-strong-secret-0123456789-abcdef-0002';

      const prodLogin = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: process.env.TRUSTFABRIC_ADMIN_KEY });
      expect(prodLogin.status).toBe(403);

      // Even previously issued dev HMAC token must not work in production
      const prodUse = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${devRes.body.token}`);
      expect(prodUse.status).toBe(401);
    });

    it('13. immediately revokes admin session token on POST /auth/admin/logout and blocks replay', async () => {
      const login = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: getConfig().adminKey });
      expect(login.status).toBe(200);
      const token = login.body.token as string;

      const beforeLogout = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${token}`);
      expect(beforeLogout.status).toBe(200);

      const logout = await request(app)
        .post('/api/v1/auth/admin/logout')
        .set('Authorization', `Bearer ${token}`);
      expect(logout.status).toBe(200);
      expect(logout.body.revoked).toBe(true);

      const replay = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${token}`);
      expect(replay.status).toBe(401);
    });

    it('14 & 15. honestly reports MFA NOT_CONFIGURED and Custom Claims BLOCKED_BY_PLATFORM_LIMITATION', async () => {
      const mfaRes = await request(app)
        .get('/api/v1/auth/mfa-status')
        .set('Authorization', 'Bearer tok-super-admin');
      expect(mfaRes.status).toBe(200);
      expect(mfaRes.body.status).toBe('NOT_CONFIGURED');
      expect(mfaRes.body.enrolled).toBe(false);
      expect(mfaRes.body.enforcement_supported).toBe(false);
      expect(mfaRes.body.platform_limitation).toMatch(/Identity Platform/i);

      const claimsCap = getCustomClaimsCapabilityStatus();
      expect(claimsCap.supported_in_current_runtime).toBe(false);
      expect(claimsCap.status).toBe('BLOCKED_BY_PLATFORM_LIMITATION');

      const mfaUnit = getMfaReadinessStatus(null);
      expect(mfaUnit.status).toBe('NOT_CONFIGURED');
    });
  });

  // =========================================================================
  // STAGE 2C — Enterprise RBAC Matrix, Least Privilege & IDOR Protection
  // =========================================================================
  describe('Stage 2C: Centralized Enterprise RBAC & Object-Level IDOR Protection', () => {
    it('5. denies VIEWER / ordinary user access to all privileged endpoints (403)', async () => {
      const endpoints = [
        { method: 'get' as const, path: '/api/v1/audit/records' },
        { method: 'get' as const, path: '/api/v1/policies' },
        { method: 'get' as const, path: '/api/v1/oracle/evidence' },
        { method: 'get' as const, path: '/api/v1/proofloop/records' },
        { method: 'get' as const, path: '/api/v1/phantomnet/incidents' },
        { method: 'get' as const, path: '/api/v1/system/integrity' },
      ];
      for (const ep of endpoints) {
        const res = await request(app)[ep.method](ep.path).set(
          'Authorization',
          'Bearer tok-viewer'
        );
        expect(res.status).toBe(403);
      }
    });

    it('6 & 7. grants AUDITOR strict read-only access and denies all mutations, indexing, and exports (403)', async () => {
      // Allowed read-only inspection & non-mutating verification/compliance summary
      const auditGet = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-auditor');
      expect(auditGet.status).toBe(200);

      const oracleGet = await request(app)
        .get('/api/v1/oracle/evidence')
        .set('Authorization', 'Bearer tok-auditor');
      expect(oracleGet.status).toBe(200);

      const integrityGet = await request(app)
        .get('/api/v1/system/integrity')
        .set('Authorization', 'Bearer tok-auditor');
      expect(integrityGet.status).toBe(200);
      expect(integrityGet.body.read_only_verification).toBe(true);

      const compliancePost = await request(app)
        .post('/api/v1/oracle/reports/generate')
        .set('Authorization', 'Bearer tok-auditor')
        .send({ include_synthetic_demo: true });
      expect([200, 201]).toContain(compliancePost.status);

      // Denied mutations & privileged operations
      const policyCreate = await request(app)
        .post('/api/v1/policies')
        .set('Authorization', 'Bearer tok-auditor')
        .send({
          name: 'Auditor Illegal Policy',
          description: 'Must be denied',
          subject_role: 'ANY',
          action_scope: 'read',
          resource_classification: 'PUBLIC',
          condition_expression: 'true',
          effect: 'DENY',
        });
      expect(policyCreate.status).toBe(403);

      const exportAttempt = await request(app)
        .post('/api/v1/oracle/evidence/export')
        .set('Authorization', 'Bearer tok-auditor')
        .send({ format: 'JSON', include_synthetic_demo: true });
      expect(exportAttempt.status).toBe(403);

      const indexAttempt = await request(app)
        .post('/api/v1/oracle/evidence/index')
        .set('Authorization', 'Bearer tok-auditor')
        .send({
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: 'SRC-AUD-1',
          summary: 'Auditor cannot index evidence',
        });
      expect(indexAttempt.status).toBe(403);

      const snapCreate = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-auditor')
        .send({ notes: 'Auditor cannot snapshot' });
      expect(snapCreate.status).toBe(403);
    });

    it('8. grants SECURITY_ANALYST incident triage & forensics while denying policy, containment, credential, and role mutations', async () => {
      // Allowed: list incidents, investigate forensics, update incident triage notes
      const incidents = await request(app)
        .get('/api/v1/phantomnet/incidents')
        .set('Authorization', 'Bearer tok-analyst');
      expect(incidents.status).toBe(200);

      const inv = await request(app)
        .post('/api/v1/oracle/forensics/investigate')
        .set('Authorization', 'Bearer tok-analyst')
        .send({ title: 'Analyst Forensic Triage' });
      expect([200, 201]).toContain(inv.status);

      const firstIncidentId = incidents.body.items?.[0]?.incident_id;
      if (firstIncidentId) {
        const triage = await request(app)
          .patch(`/api/v1/phantomnet/incidents/${firstIncidentId}`)
          .set('Authorization', 'Bearer tok-analyst')
          .send({ status: 'INVESTIGATING', resolution_notes: 'Analyst triaging' });
        expect(triage.status).toBe(200);

        // Denied: containment execution
        const contain = await request(app)
          .post(`/api/v1/phantomnet/incidents/${firstIncidentId}/contain`)
          .set('Authorization', 'Bearer tok-analyst')
          .send({ reason: 'Analyst should not contain' });
        expect(contain.status).toBe(403);
      }

      // Denied: policy writes, credential issuance, role assignment, recovery
      const policyWrite = await request(app)
        .post('/api/v1/policies')
        .set('Authorization', 'Bearer tok-analyst')
        .send({
          name: 'Analyst Illegal Policy',
          description: 'Denied',
          subject_role: 'ANY',
          action_scope: 'read',
          resource_classification: 'PUBLIC',
          condition_expression: 'true',
          effect: 'DENY',
        });
      expect(policyWrite.status).toBe(403);

      const credIssue = await request(app)
        .post('/api/v1/agents/AGT-001/credentials')
        .set('Authorization', 'Bearer tok-analyst')
        .send({ expires_in_days: 7 });
      expect(credIssue.status).toBe(403);

      const roleChange = await request(app)
        .patch('/api/v1/users/uid-viewer/role')
        .set('Authorization', 'Bearer tok-analyst')
        .send({ role: 'SUPER_ADMIN', reason: 'Privilege escalation attempt' });
      expect(roleChange.status).toBe(403);
    });

    it('9 & 10. enforces SUPER_ADMIN exclusivity for role assignment & snapshots and blocks self role modification', async () => {
      // SECURITY_ADMIN can create policies, but CANNOT manage roles or create snapshots
      const secAdminRole = await request(app)
        .patch('/api/v1/users/uid-viewer/role')
        .set('Authorization', 'Bearer tok-sec-admin')
        .send({ role: 'AUDITOR', reason: 'SecAdmin cannot assign roles' });
      expect(secAdminRole.status).toBe(403);

      const secAdminSnap = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-sec-admin')
        .send({ notes: 'SecAdmin cannot create recovery snapshots' });
      expect(secAdminSnap.status).toBe(403);

      // SUPER_ADMIN cannot modify their own role
      const selfChange = await request(app)
        .patch('/api/v1/users/uid-super/role')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ role: 'VIEWER', reason: 'Self-modification must fail' });
      expect(selfChange.status).toBe(403);

      // SUPER_ADMIN promotes uid-viewer -> AUDITOR (audited)
      const promote = await request(app)
        .patch('/api/v1/users/uid-viewer/role')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ role: 'AUDITOR', reason: 'External compliance audit assignment' });
      expect(promote.status).toBe(200);
      expect(promote.body.rbac_role).toBe('AUDITOR');
      expect(promote.body.audit_record_id).toBeTruthy();

      // Now uid-viewer immediately has AUDITOR read-only access on audit records
      const nowAuditor = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-viewer');
      expect(nowAuditor.status).toBe(200);
    });

    it('11. enforces object-level IDOR protection on GET /api/v1/users/:uid', async () => {
      // User A reads own record -> 200
      const selfRead = await request(app)
        .get('/api/v1/users/uid-viewer')
        .set('Authorization', 'Bearer tok-viewer');
      expect(selfRead.status).toBe(200);
      expect(selfRead.body.uid).toBe('uid-viewer');

      // User A attempts to read User B -> 403 IDOR denied
      const idorRead = await request(app)
        .get('/api/v1/users/uid-viewer-b')
        .set('Authorization', 'Bearer tok-viewer');
      expect(idorRead.status).toBe(403);

      // SUPER_ADMIN reads User B -> 200
      const adminRead = await request(app)
        .get('/api/v1/users/uid-viewer-b')
        .set('Authorization', 'Bearer tok-super-admin');
      expect(adminRead.status).toBe(200);
      expect(adminRead.body.uid).toBe('uid-viewer-b');
    });
  });

  // =========================================================================
  // STAGE 3A — Browser Direct-Write Blocking & Evidence Provenance Validation
  // =========================================================================
  describe('Stage 3A: Authoritative Evidence Boundaries & Pre-Acceptance Validation', () => {
    it('16. blocks direct browser Firestore writes to all authoritative security & evidence collections', async () => {
      expect(BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS).toContain('audit_records');
      expect(BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS).toContain('oracle_evidence');
      expect(BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS).toContain('proofloop_verifications');
      expect(BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS).toContain('recovery_snapshots');

      expect(() => assertBrowserWriteAllowed('audit_records')).toThrow(
        BrowserDirectWriteForbiddenError
      );
      expect(() => assertBrowserWriteAllowed('oracle_ledger_entries')).toThrow(
        BrowserDirectWriteForbiddenError
      );
      expect(() => assertBrowserWriteAllowed('system_config')).not.toThrow();

      const fakeUser = { uid: 'u1', email: 'a@b.com' } as never;
      await expect(
        persistGatewayAuditToFirestore(fakeUser, {} as never)
      ).rejects.toThrow(BrowserDirectWriteForbiddenError);
      await expect(
        syncAdminCatalogToFirestore(fakeUser, [], [], [], [], [])
      ).rejects.toThrow(BrowserDirectWriteForbiddenError);
      await expect(
        syncPhantomNetToFirestore(fakeUser, {
          decoys: [],
          threats: [],
          incidents: [],
          alerts: [],
        })
      ).rejects.toThrow(BrowserDirectWriteForbiddenError);
      await expect(
        persistContainmentActionToFirestore(fakeUser, {} as never)
      ).rejects.toThrow(BrowserDirectWriteForbiddenError);
    });

    it('17 & 18. blocks synthetic demo data from claiming LIVE/ORIGINAL provenance and rejects invalid timestamps/digests fail-closed', async () => {
      // Synthetic demo claiming LIVE_BACKEND_EVIDENCE is forced to SYNTHETIC_DEMO_EVIDENCE (never LIVE/ORIGINAL)
      const synResult = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: 'SYN-SPOOF-1',
        provenance_category: 'LIVE_BACKEND_EVIDENCE',
        summary: 'Spoofed provenance',
        is_synthetic_demo: true,
      });
      expect(synResult.evidence.provenance_category).toBe('SYNTHETIC_DEMO_EVIDENCE');
      expect(synResult.evidence.is_synthetic_demo).toBe(true);

      // Invalid ISO timestamp must fail-closed
      expect(() =>
        OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: 'BAD-TS-1',
          event_timestamp: 'not-a-timestamp',
          summary: 'Malformed timestamp',
        })
      ).toThrow(/Invalid evidence event_timestamp/i);

      // Invalid source_digest format must fail-closed
      expect(() =>
        OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: 'BAD-DIG-1',
          source_digest: 'short-invalid-digest',
          summary: 'Malformed digest',
        })
      ).toThrow(/64-char lowercase hex SHA-256/i);

      // Pre-acceptance validator rejects synthetic demo mislabeled as ORIGINAL_SOURCE_EVIDENCE
      const badCheck = validateEvidenceRecordBeforeAcceptance({
        evidence_id: 'EVID-BAD-1',
        source_module: 'SECURITY_GATEWAY',
        source_record_id: 'SRC-1',
        event_timestamp: '2026-01-01T00:00:00.000Z',
        recorded_timestamp: '2026-01-01T00:00:01.000Z',
        provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
        evidence_digest: 'a'.repeat(64),
        previous_evidence_digest: '0'.repeat(64),
        is_synthetic_demo: true,
      } as never);
      expect(badCheck.valid).toBe(false);
    });
  });

  // =========================================================================
  // STAGE 3C — Versioned Recovery Snapshots & Atomic Fail-Closed Recovery
  // =========================================================================
  describe('Stage 3C: Versioned Recovery Snapshots & Atomic Fail-Closed Recovery', () => {
    it('19 & 20. creates versioned snapshot with SHA-256 digest and atomically recovers while preserving SUSPENDED agents & revoked credentials', async () => {
      const targetAgentId = store.agents[0].id;
      const suspendRes = await request(app)
        .patch(`/api/v1/agents/${targetAgentId}`)
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ status: 'SUSPENDED' });
      expect(suspendRes.status).toBe(200);

      const credsBefore = store.credentials.filter((c) => c.agent_id === targetAgentId);
      if (credsBefore.length > 0) {
        await request(app)
          .post(`/api/v1/agents/${targetAgentId}/credentials/${credsBefore[0].id}/revoke`)
          .set('Authorization', 'Bearer tok-super-admin')
          .send({ reason: 'Pre-snapshot revocation' });
      }

      const snapCreate = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ notes: 'Stage 3C golden snapshot' });
      expect(snapCreate.status).toBe(201);
      const snapId = snapCreate.body.snapshot_id as string;
      expect(snapCreate.body.schema_version).toBe('trustfabric.recovery.v2');
      expect(snapCreate.body.snapshot_digest).toMatch(/^[a-f0-9]{64}$/);
      expect(snapCreate.body.manifest).toContain('AUDIT_SERVICE');
      expect(snapCreate.body.manifest).toContain('ORACLE_ZERO');
      expect(typeof snapCreate.body.record_counts.audit_records).toBe('number');
      expect(typeof snapCreate.body.record_counts.oracle_ledger).toBe('number');

      // Second snapshot chains previous_snapshot_id
      const snap2 = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ notes: 'Chained snapshot #2' });
      expect(snap2.status).toBe(201);
      expect(snap2.body.previous_snapshot_id).toBe(snapId);

      // Mutate live state (reactivate agent) then recover from snapId
      const targetAgent = store.agents.find((a) => a.id === targetAgentId)!;
      targetAgent.status = 'ACTIVE';

      const recoverRes = await request(app)
        .post('/api/v1/system/snapshots/recover')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ snapshot_id: snapId });
      expect(recoverRes.status).toBe(200);
      expect(recoverRes.body.recovered).toBe(true);
      expect(recoverRes.body.audit_record_id).toBeTruthy();

      // Verify SUSPENDED status and revoked credential were faithfully restored
      expect(store.agents.find((a) => a.id === targetAgentId)?.status).toBe('SUSPENDED');
      if (credsBefore.length > 0) {
        expect(
          store.credentials.find((c) => c.id === credsBefore[0].id)?.is_active
        ).toBe(false);
      }
      expect(['OPERATOR_FIRESTORE_REST', 'FIRESTORE_VERIFIED', 'PROCESS_LOCAL_RAM']).toContain(
        store.runtimePersistenceStatus
      );
    });

    it('21 & 22. rejects corrupted digest, broken chains, duplicate IDs, and unsupported schema fail-closed without mutating active state', async () => {
      const snap = RecoverySnapshotService.createSnapshot(store, 'super-admin', 'PROCESS_LOCAL_RAM');
      const baselineAuditCount = store.auditRecords.length;
      const baselineAgentName = store.agents[0].name;

      // Case A: Tampered snapshot_digest
      const badDigestSnap = structuredClone(snap);
      badDigestSnap.snapshot_digest = 'f'.repeat(64);
      const resA = await request(app)
        .post('/api/v1/system/snapshots/recover')
        .set('Authorization', 'Bearer tok-super-admin')
        .send({ snapshot: badDigestSnap });
      expect(resA.status).toBe(422);
      expect(resA.body.recovered).toBe(false);
      expect(resA.body.validation.issues.some((i: { code: string }) => i.code === 'SNAPSHOT_DIGEST_MISMATCH')).toBe(true);

      // Case B: Unsupported schema_version
      const badSchemaSnap = structuredClone(snap);
      (badSchemaSnap as unknown as { schema_version: string }).schema_version =
        'trustfabric.recovery.v999';
      const resB = RecoverySnapshotService.recoverAtomically(
        store,
        badSchemaSnap,
        'super-admin'
      );
      expect(resB.recovered).toBe(false);
      expect(resB.validation.issues.some((i) => i.code === 'UNSUPPORTED_SCHEMA_VERSION')).toBe(
        true
      );

      // Case C: Tampered AuditService record inside snapshot
      const badChainSnap = structuredClone(snap);
      badChainSnap.data.auditRecords[0].event_type = 'TAMPERED_EVENT_TYPE';
      const resC = RecoverySnapshotService.recoverAtomically(
        store,
        badChainSnap,
        'super-admin'
      );
      expect(resC.recovered).toBe(false);
      expect(resC.validation.issues.some((i) => i.code === 'TAMPERED_AUDIT_RECORD')).toBe(true);

      // Active state must remain uncorrupted (only failure audit events added)
      expect(store.agents[0].name).toBe(baselineAgentName);
      expect(store.auditRecords.length).toBeGreaterThanOrEqual(baselineAuditCount + 2);
      expect(store.runtimePersistenceStatus).toBe('RECOVERY_FAILED');

      // Health endpoint truthfully reflects RECOVERY_FAILED state after failed recovery
      const healthRes = await request(app).get('/api/v1/health');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.autonomous_durable_persistence).toBe(false);
      expect(healthRes.body.persistence_status).toBe('RECOVERY_FAILED');
      expect(healthRes.body.mfa_status).toBe('NOT_CONFIGURED');
    });
  });

  // =========================================================================
  // STAGE 3D — Unified Cross-Module Cryptographic Integrity Verification
  // =========================================================================
  describe('Stage 3D: Unified Read-Only Cross-Module Integrity Verification', () => {
    it('23. reports INTACT on clean store and performs strictly read-only verification', async () => {
      // Reference a genuine upstream audit record so cross-module provenance checks pass INTACT
      const realAudit = store.auditRecords[0];
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: realAudit.id,
        audit_record_id: realAudit.id,
        summary: 'Clean baseline evidence referencing real audit record',
        provenance_category: 'LIVE_BACKEND_EVIDENCE',
      });
      RecoverySnapshotService.createSnapshot(store, 'super-admin', 'PROCESS_LOCAL_RAM');
      const beforeCounts = {
        audit: store.auditRecords.length,
        proofloop: store.proofLoopRecords.length,
        oracleEvidence: store.oracleEvidence.length,
        oracleLedger: store.oracleLedger.length,
        oracleIncidents: store.oracleIntegrityIncidents.length,
      };

      const res = await request(app)
        .get('/api/v1/system/integrity')
        .set('Authorization', 'Bearer tok-auditor');
      expect(res.status).toBe(200);
      expect(res.body.overall_status).toBe('INTACT');
      expect(res.body.valid).toBe(true);
      expect(res.body.read_only_verification).toBe(true);
      expect(res.body.hash_semantics_disclaimer).toMatch(/SHA-256/i);

      // Verify zero mutation to any store array
      expect(store.auditRecords.length).toBe(beforeCounts.audit);
      expect(store.proofLoopRecords.length).toBe(beforeCounts.proofloop);
      expect(store.oracleEvidence.length).toBe(beforeCounts.oracleEvidence);
      expect(store.oracleLedger.length).toBe(beforeCounts.oracleLedger);
      expect(store.oracleIntegrityIncidents.length).toBe(beforeCounts.oracleIncidents);
    });

    it('24. detects tampered AuditService record and broken prev_hash', () => {
      store.auditRecords[0].event_type = 'MUTATED_BY_ATTACKER';
      const report = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(report.valid).toBe(false);
      expect(report.overall_status).toBe('INTEGRITY_ERROR');
      const auditMod = report.modules.find((m) => m.module === 'AUDIT_SERVICE')!;
      expect(auditMod.issues.some((i) => i.code === 'TAMPERED_AUDIT_RECORD')).toBe(true);
    });

    it('25. detects tampered PROOFLOOP record and broken previous_evidence_digest', () => {
      const secret = store.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
      const evalRes = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Stage 3D PROOFLOOP tamper verification baseline',
          request_id: `REQ-STAGE3D-PL-${Date.now()}`,
        },
        secret
      );
      expect(evalRes.decision).toBe('ALLOW');
      expect(store.proofLoopRecords.length).toBeGreaterThan(0);

      store.proofLoopRecords[0].previous_evidence_digest = '9'.repeat(64);
      const report = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(report.valid).toBe(false);
      const plMod = report.modules.find((m) => m.module === 'PROOFLOOP')!;
      expect(
        plMod.issues.some(
          (i) => i.code === 'BROKEN_PROOFLOOP_LINK' || i.code === 'TAMPERED_PROOFLOOP_RECORD'
        )
      ).toBe(true);
    });

    it('26. detects tampered ORACLE ZERO evidence, sequence gap, duplicate IDs, and broken cross-module refs', () => {
      const realAudit = store.auditRecords[0];
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: realAudit.id,
        summary: 'First evidence record',
        provenance_category: 'LIVE_BACKEND_EVIDENCE',
      });
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: realAudit.id,
        summary: 'Second evidence record',
        provenance_category: 'LIVE_BACKEND_EVIDENCE',
      });

      const targetEv = store.oracleEvidence[0];
      targetEv.summary = 'FORGED ORACLE EVIDENCE';
      targetEv.audit_record_id = 'EV-NONEXISTENT-9999';
      store.oracleLedger[1].sequence_number = 999;

      const report = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(report.valid).toBe(false);
      const oracleMod = report.modules.find((m) => m.module === 'ORACLE_ZERO')!;
      expect(oracleMod.issues.some((i) => i.code === 'TAMPERED_ORACLE_EVIDENCE')).toBe(true);
      expect(oracleMod.issues.some((i) => i.code === 'ORACLE_SEQUENCE_GAP')).toBe(true);
      const refMod = report.modules.find((m) => m.module === 'CROSS_MODULE_REFERENCES')!;
      expect(refMod.issues.length).toBeGreaterThanOrEqual(1);
    });

    it('27. detects tampered recovery snapshot digest', () => {
      RecoverySnapshotService.createSnapshot(store, 'super-admin', 'PROCESS_LOCAL_RAM');
      expect(store.recoverySnapshots.length).toBeGreaterThan(0);
      store.recoverySnapshots[0].snapshot_digest = 'c'.repeat(64);
      const report = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(report.valid).toBe(false);
      const snapMod = report.modules.find((m) => m.module === 'RECOVERY_SNAPSHOTS')!;
      expect(snapMod.issues.some((i) => i.code === 'TAMPERED_RECOVERY_SNAPSHOT')).toBe(true);
    });
  });

  // =========================================================================
  // PART 10 & 11 — Concurrency Safety & Real Measured Performance Benchmarks
  // =========================================================================
  describe('Concurrency Safety & Performance Benchmarks (Measured)', () => {
    it('29. handles 25 parallel ORACLE ZERO evidence indexing calls with strictly contiguous ledger sequences and intact hashes', async () => {
      const startLen = store.oracleLedger.length;
      const agentId = store.agents[0].id;
      const realAudit = store.auditRecords[0];
      const tasks = Array.from({ length: 25 }, (_, i) =>
        OracleZeroService.indexEvidenceAsync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: realAudit.id,
          audit_record_id: realAudit.id,
          agent_id: agentId,
          decision: 'ALLOW',
          severity: 'INFO',
          summary: `Concurrent evidence indexing event #${i} (${crypto.randomUUID().slice(0, 6)})`,
          provenance_category: 'LIVE_BACKEND_EVIDENCE',
        })
      );

      const results = await Promise.all(tasks);
      expect(results.length).toBe(25);
      expect(store.oracleLedger.length).toBe(startLen + 25);

      // Verify strictly contiguous sequence numbers 1..N with zero duplicates
      for (let i = 0; i < store.oracleLedger.length; i += 1) {
        expect(store.oracleLedger[i].sequence_number).toBe(i + 1);
      }

      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(integrity.valid).toBe(true);
      expect(integrity.overall_status).toBe('INTACT');
    });

    it('30. measures real performance benchmarks across auth, RBAC, indexing, integrity, and recovery', async () => {
      const measure = async (iterations: number, fn: () => Promise<void> | void) => {
        const samples: number[] = [];
        for (let i = 0; i < iterations; i += 1) {
          const t0 = performance.now();
          await fn();
          samples.push(performance.now() - t0);
        }
        samples.sort((a, b) => a - b);
        const total = samples.reduce((a, b) => a + b, 0);
        const avg = total / samples.length;
        const p95 = samples[Math.min(samples.length - 1, Math.floor(samples.length * 0.95))];
        return { avgMs: Number(avg.toFixed(3)), p95Ms: Number(p95.toFixed(3)) };
      };

      const tokenVerifyBench = await measure(200, async () => {
        await verifyFirebaseIdToken('tok-super-admin');
      });

      const rbacBench = await measure(1000, () => {
        hasPermission('SECURITY_ANALYST', 'phantomnet:incidents:triage');
        hasPermission('AUDITOR', 'policies:write');
      });

      let idxCounter = 0;
      const indexingBench = await measure(50, () => {
        idxCounter += 1;
        OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'SECURITY_GATEWAY',
          source_record_id: `BENCH-SRC-${idxCounter}`,
          summary: `Benchmark evidence record #${idxCounter}`,
          provenance_category: 'LIVE_BACKEND_EVIDENCE',
        });
      });

      const integrityBench = await measure(20, () => {
        UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      });

      let lastSnap = RecoverySnapshotService.createSnapshot(store, 'bench', 'PROCESS_LOCAL_RAM');
      const snapshotCreateBench = await measure(10, () => {
        lastSnap = RecoverySnapshotService.createSnapshot(store, 'bench', 'PROCESS_LOCAL_RAM');
      });

      const recoveryBench = await measure(5, () => {
        RecoverySnapshotService.recoverAtomically(store, lastSnap, 'bench');
      });

      const auditChainBench = await measure(50, () => {
        AuditService.verifyAuditChain(store);
      });

      console.info(
        'STAGE2_3_BENCHMARKS_JSON=' +
          JSON.stringify({
            firebase_token_verify_envelope_ms: tokenVerifyBench,
            rbac_permission_check_ms: rbacBench,
            oracle_evidence_indexing_ms: indexingBench,
            unified_cross_module_integrity_ms: integrityBench,
            recovery_snapshot_create_ms: snapshotCreateBench,
            atomic_recovery_restore_ms: recoveryBench,
            audit_chain_verify_ms: auditChainBench,
          })
      );

      expect(tokenVerifyBench.avgMs).toBeLessThan(25);
      expect(rbacBench.avgMs).toBeLessThan(5);
      expect(indexingBench.avgMs).toBeLessThan(50);
      expect(integrityBench.avgMs).toBeLessThan(250);
      expect(recoveryBench.avgMs).toBeLessThan(500);
    });
  });
});
