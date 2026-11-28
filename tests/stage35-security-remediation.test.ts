import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app';
import { getConfig } from '../server/config';
import {
  clearOperatorRoleOverridesForTests,
  clearRevokedSessionsForTests,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
  setUserRolePersistenceWriterForTests,
  type VerifiedFirebaseClaims,
} from '../server/security/auth';
import {
  hasPermission,
  isSuperAdminRole,
  normalizeEnterpriseRole,
  type EnterpriseRole,
} from '../server/security/rbac';
import { SecurityGatewayEngine } from '../server/services/gatewayEngine';
import { RecoverySnapshotService } from '../server/services/recoverySnapshotService';
import { UnifiedIntegrityService } from '../server/services/unifiedIntegrityService';
import { TrustFabricStore } from '../server/store';
import { resolveInitialFirestoreProfileRole } from '../src/services/firestoreSync';

const TEST_SUPER_ADMIN_EMAIL = 'superadmin@trustfabric.test';

const PROJECT_ID = getConfig().firebaseProjectId || 'gen-lang-client-0519081450';
const rulesText = fs.readFileSync(
  path.resolve(process.cwd(), 'firestore.rules'),
  'utf8'
);

function makeClaims(
  overrides: Partial<VerifiedFirebaseClaims> = {}
): VerifiedFirebaseClaims {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    uid: 'uid-default',
    email: 'operator@trustfabric.local',
    email_verified: true,
    iss: `https://securetoken.google.com/${PROJECT_ID}`,
    aud: PROJECT_ID,
    exp: nowSec + 3600,
    iat: nowSec - 10,
    ...overrides,
  };
}

describe('TRUSTFABRIC NEXUS — Stage 3.5 Critical Security Remediation Adversarial Suite', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  // Simulated durable Firestore `/users/{uid}` collection that survives server restarts
  const firestoreUsersCollection = new Map<
    string,
    { uid: string; role: EnterpriseRole | 'admin' | 'user'; email?: string }
  >();
  const tokenDirectory = new Map<string, VerifiedFirebaseClaims>();

  beforeEach(() => {
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    firestoreUsersCollection.clear();
    tokenDirectory.clear();

    tokenDirectory.set(
      'tok-bootstrap-super',
      makeClaims({
        uid: 'uid-bootstrap-super',
        email: TEST_SUPER_ADMIN_EMAIL,
      })
    );
    tokenDirectory.set(
      'tok-sec-admin',
      makeClaims({
        uid: 'uid-sec-admin',
        email: 'sec-admin@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-legacy-admin',
      makeClaims({
        uid: 'uid-legacy-admin',
        email: 'legacy-admin@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-analyst',
      makeClaims({
        uid: 'uid-analyst',
        email: 'analyst@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-auditor',
      makeClaims({
        uid: 'uid-auditor',
        email: 'auditor@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-ordinary',
      makeClaims({
        uid: 'uid-ordinary',
        email: 'ordinary@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-stale-claim-admin',
      makeClaims({
        uid: 'uid-stale-claim',
        email: 'former-admin@trustfabric.local',
        admin: true,
        role: 'SUPER_ADMIN',
        rbac_role: 'SUPER_ADMIN',
      })
    );
    tokenDirectory.set(
      'tok-restart-target',
      makeClaims({
        uid: 'uid-restart-target',
        email: 'target-restart@trustfabric.local',
      })
    );
    tokenDirectory.set(
      'tok-fail-target',
      makeClaims({
        uid: 'uid-fail-target',
        email: 'target-fail@trustfabric.local',
      })
    );

    firestoreUsersCollection.set('uid-bootstrap-super', {
      uid: 'uid-bootstrap-super',
      role: 'SUPER_ADMIN',
      email: TEST_SUPER_ADMIN_EMAIL,
    });
    firestoreUsersCollection.set('uid-sec-admin', {
      uid: 'uid-sec-admin',
      role: 'SECURITY_ADMIN',
      email: 'sec-admin@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-legacy-admin', {
      uid: 'uid-legacy-admin',
      role: 'admin',
      email: 'legacy-admin@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-analyst', {
      uid: 'uid-analyst',
      role: 'SECURITY_ANALYST',
      email: 'analyst@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-auditor', {
      uid: 'uid-auditor',
      role: 'AUDITOR',
      email: 'auditor@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-ordinary', {
      uid: 'uid-ordinary',
      role: 'VIEWER',
      email: 'ordinary@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-restart-target', {
      uid: 'uid-restart-target',
      role: 'VIEWER',
      email: 'target-restart@trustfabric.local',
    });
    firestoreUsersCollection.set('uid-fail-target', {
      uid: 'uid-fail-target',
      role: 'VIEWER',
      email: 'target-fail@trustfabric.local',
    });

    setFirebaseTokenVerifierForTests(async (rawToken: string) => {
      const claims = tokenDirectory.get(rawToken);
      if (!claims) {
        throw new Error('Invalid or unknown Firebase ID token');
      }
      return claims;
    });

    setUserRoleLookupForTests(async (uid: string) => {
      return firestoreUsersCollection.get(uid)?.role ?? null;
    });

    setUserRolePersistenceWriterForTests(async (req) => {
      firestoreUsersCollection.set(req.targetUid, {
        uid: req.targetUid,
        role: req.role,
        email: req.email ?? firestoreUsersCollection.get(req.targetUid)?.email,
      });
      return {
        persisted: true,
        persistence_mode: 'FIRESTORE_REST',
        document_path: `users/${req.targetUid}`,
        durable_across_restart: true,
      };
    });

    const created = createSecurityApiApp({ seed: true });
    store = created.store;
    app = created.app;
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setUserRolePersistenceWriterForTests(null);
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
  });

  // =========================================================================
  // 1. Firestore Role Privilege Escalation & RBAC Consistency
  // =========================================================================
  describe('1. Remediation #1 — Firestore Role Privilege Escalation & RBAC Equivalence', () => {
    it('blocks SECURITY_ADMIN from acquiring Firestore or backend SUPER_ADMIN privileges', async () => {
      // Firestore rules: isSuperAdmin() must ONLY allow isBootstrappedAdmin() or canonical role == 'SUPER_ADMIN'
      const superAdminFnStart = rulesText.indexOf('function isSuperAdmin()');
      const superAdminFnEnd = rulesText.indexOf('\n    }', superAdminFnStart) + 6;
      const superAdminFnBody = rulesText.slice(superAdminFnStart, superAdminFnEnd);
      expect(superAdminFnBody).toContain(".data.role == 'SUPER_ADMIN'");
      expect(superAdminFnBody).not.toContain("'admin'");
      expect(superAdminFnBody).not.toContain("'SECURITY_ADMIN'");

      // Backend: SECURITY_ADMIN is denied all SUPER_ADMIN-only governance routes
      const roleAttempt = await request(app)
        .patch('/api/v1/users/uid-ordinary/role')
        .set('Authorization', 'Bearer tok-sec-admin')
        .send({ role: 'SUPER_ADMIN', reason: 'Escalation attempt by SECURITY_ADMIN' });
      expect(roleAttempt.status).toBe(403);

      const selfAttempt = await request(app)
        .patch('/api/v1/users/uid-sec-admin/role')
        .set('Authorization', 'Bearer tok-sec-admin')
        .send({ role: 'SUPER_ADMIN', reason: 'Self-escalation attempt' });
      expect(selfAttempt.status).toBe(403);

      const snapAttempt = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-sec-admin')
        .send({ notes: 'SECURITY_ADMIN snapshot escalation attempt' });
      expect(snapAttempt.status).toBe(403);

      const rehydrateAttempt = await request(app)
        .post('/api/v1/system/rehydrate')
        .set('Authorization', 'Bearer tok-sec-admin');
      expect(rehydrateAttempt.status).toBe(403);
    });

    it('forces canonical least-privileged VIEWER role when SECURITY_ADMIN creates their initial user profile', () => {
      // SECURITY_ADMIN creating initial Firestore profile must NEVER receive 'admin' or 'SUPER_ADMIN'
      const secAdminInitial = resolveInitialFirestoreProfileRole(
        'sec-admin@trustfabric.local',
        true,
        'SECURITY_ADMIN'
      );
      expect(secAdminInitial).toBe('VIEWER');

      // Even if a compromised frontend passes 'SUPER_ADMIN' for a non-bootstrap account, it resolves to 'VIEWER'
      const forgedFrontendRole = resolveInitialFirestoreProfileRole(
        'sec-admin@trustfabric.local',
        true,
        'SUPER_ADMIN'
      );
      expect(forgedFrontendRole).toBe('VIEWER');

      // Even with a verified email and client-supplied 'SUPER_ADMIN', initial profile creation always fails closed to 'VIEWER'
      const unverifiedBootstrap = resolveInitialFirestoreProfileRole(
        TEST_SUPER_ADMIN_EMAIL,
        false,
        'SUPER_ADMIN'
      );
      expect(unverifiedBootstrap).toBe('VIEWER');

      const verifiedClientAttempt = resolveInitialFirestoreProfileRole(
        TEST_SUPER_ADMIN_EMAIL.toUpperCase(),
        true,
        'SUPER_ADMIN'
      );
      expect(verifiedClientAttempt).toBe('VIEWER');
    });

    it('blocks ordinary users and non-SUPER_ADMIN roles from modifying Firestore or backend user roles', async () => {
      // Verify Firestore rules /users/{userId} update rule forbids owner from changing role
      const usersMatchStart = rulesText.indexOf('match /users/{userId}');
      const usersMatchEnd = rulesText.indexOf('match /credentials/{credentialId}');
      const usersBlock = rulesText.slice(usersMatchStart, usersMatchEnd);
      expect(usersBlock).toContain(
        "isOwner(userId) && incoming().role == existing().role && incoming().diff(existing()).affectedKeys().hasOnly(['displayName', 'updatedAt'])"
      );
      // Verify /users/{userId} self-create rule strictly enforces least-privilege VIEWER/user (no hardcoded bootstrap email)
      expect(usersBlock).toContain("incoming().role in ['VIEWER', 'user']");
      expect(usersBlock).not.toContain('isBootstrappedAdmin');

      // Verify backend rejects ordinary user, AUDITOR, SECURITY_ANALYST, SECURITY_ADMIN, and SUPER_ADMIN self-mod
      for (const tok of [
        'tok-ordinary',
        'tok-auditor',
        'tok-analyst',
        'tok-sec-admin',
      ]) {
        const res = await request(app)
          .patch('/api/v1/users/uid-ordinary/role')
          .set('Authorization', `Bearer ${tok}`)
          .send({ role: 'SUPER_ADMIN', reason: 'Unauthorized role modification' });
        expect(res.status).toBe(403);
      }

      // SUPER_ADMIN cannot modify their own role by UID or email
      const selfByUid = await request(app)
        .patch('/api/v1/users/uid-bootstrap-super/role')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ role: 'VIEWER', reason: 'Self-modification by UID' });
      expect(selfByUid.status).toBe(403);

      const selfByEmail = await request(app)
        .patch('/api/v1/users/uid-other-alias/role')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({
          role: 'VIEWER',
          email: TEST_SUPER_ADMIN_EMAIL.toUpperCase(),
          reason: 'Self-modification by email',
        });
      expect(selfByEmail.status).toBe(403);
    });

    it('preserves legacy admin operational compatibility WITHOUT silently elevating legacy accounts to SUPER_ADMIN', async () => {
      // Backend RBAC: legacy 'admin' normalizes to SECURITY_ADMIN (not SUPER_ADMIN)
      expect(normalizeEnterpriseRole('admin')).toBe('SECURITY_ADMIN');
      expect(normalizeEnterpriseRole('administrator')).toBe('SECURITY_ADMIN');
      expect(isSuperAdminRole(normalizeEnterpriseRole('admin'))).toBe(false);

      // Legacy Firestore 'admin' user gets operational admin access (e.g., GET /audit/records)
      const meRes = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-legacy-admin');
      expect(meRes.status).toBe(200);
      expect(meRes.body.rbac_role).toBe('SECURITY_ADMIN');
      expect(meRes.body.role).toBe('admin');

      const auditRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-legacy-admin');
      expect(auditRes.status).toBe(200);

      // Legacy Firestore 'admin' user is DENIED SUPER_ADMIN-only operations
      const roleRes = await request(app)
        .patch('/api/v1/users/uid-ordinary/role')
        .set('Authorization', 'Bearer tok-legacy-admin')
        .send({ role: 'AUDITOR', reason: 'Legacy admin must not manage roles' });
      expect(roleRes.status).toBe(403);

      const snapRes = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-legacy-admin')
        .send({ notes: 'Legacy admin must not create snapshots' });
      expect(snapRes.status).toBe(403);
    });

    it('enforces equivalent privilege boundaries between backend RBAC and Firestore rules across all role tiers', () => {
      // Parse Firestore helper role sets directly from firestore.rules
      const superAdminFn = rulesText.slice(
        rulesText.indexOf('function isSuperAdmin()'),
        rulesText.indexOf('function isAdmin()')
      );
      const adminFn = rulesText.slice(
        rulesText.indexOf('function isAdmin()'),
        rulesText.indexOf('function isAuditor()')
      );
      const auditorFn = rulesText.slice(
        rulesText.indexOf('function isAuditor()'),
        rulesText.indexOf('function isReadOnlyAuditorOrAdmin()')
      );

      const firestoreEval = (roleStr: string) => {
        const isSuper =
          superAdminFn.includes(".data.role == 'SUPER_ADMIN'") &&
          roleStr === 'SUPER_ADMIN';
        const isOpAdmin =
          adminFn.includes("['SUPER_ADMIN', 'SECURITY_ADMIN', 'admin']") &&
          ['SUPER_ADMIN', 'SECURITY_ADMIN', 'admin'].includes(roleStr);
        const isAud =
          auditorFn.includes(".data.role == 'AUDITOR'") &&
          roleStr === 'AUDITOR';
        return { isSuper, isOpAdmin, isAud };
      };

      const roleMatrix: Array<EnterpriseRole | 'admin' | 'user'> = [
        'SUPER_ADMIN',
        'SECURITY_ADMIN',
        'admin',
        'SECURITY_ANALYST',
        'AUDITOR',
        'VIEWER',
        'user',
      ];

      for (const rawRole of roleMatrix) {
        const backendRole = normalizeEnterpriseRole(rawRole);
        const fsPerms = firestoreEval(rawRole);

        // SUPER_ADMIN equivalence (role governance + recovery snapshots)
        expect(hasPermission(backendRole, 'users:manage_roles')).toBe(
          fsPerms.isSuper
        );
        expect(hasPermission(backendRole, 'system:snapshot:create')).toBe(
          fsPerms.isSuper
        );

        // Operational Admin equivalence (policies/agents/containment writes)
        expect(hasPermission(backendRole, 'system:admin')).toBe(
          fsPerms.isOpAdmin
        );

        // Read-only Auditor equivalence (audit read without write)
        if (rawRole === 'AUDITOR') {
          expect(fsPerms.isAud).toBe(true);
          expect(fsPerms.isOpAdmin).toBe(false);
          expect(hasPermission(backendRole, 'audit:read')).toBe(true);
          expect(hasPermission(backendRole, 'policies:write')).toBe(false);
        }
      }
    });
  });

  // =========================================================================
  // 2. Recovery Rollback Prevention for Newer Security Actions
  // =========================================================================
  describe('2. Remediation #2 — Recovery Monotonic Security Preservation', () => {
    it('prevents an older snapshot from reactivating a credential revoked AFTER snapshot creation', async () => {
      const targetAgentId = 'AGT-FIN-001';
      const activeCred = store.credentials.find(
        (c) => c.agent_id === targetAgentId && c.is_active
      )!;
      const secret = store.demoSandboxSecrets.get(targetAgentId)!;
      expect(activeCred).toBeDefined();
      expect(activeCred.is_active).toBe(true);
      expect(activeCred.revoked_at).toBeNull();

      // 1. Create snapshot S1 while credential is ACTIVE
      const snapRes = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ notes: 'Pre-revocation baseline snapshot' });
      expect(snapRes.status).toBe(201);
      const olderSnapshotId = snapRes.body.snapshot_id as string;

      // Confirm credential works before revocation
      const preRevokeEval = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: targetAgentId,
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Pre-revocation check',
          request_id: `REQ-PRE-REV-${Date.now()}`,
        },
        secret
      );
      expect(preRevokeEval.decision).toBe('ALLOW');

      // 2. Revoke the credential AFTER snapshot S1 creation
      const revokeReason = 'Stage 3.5 post-snapshot credential compromise';
      const revokeRes = await request(app)
        .post(`/api/v1/agents/${targetAgentId}/credentials/${activeCred.id}/revoke`)
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ reason: revokeReason });
      expect(revokeRes.status).toBe(200);

      const revokedAfterAction = store.credentials.find((c) => c.id === activeCred.id)!;
      expect(revokedAfterAction.is_active).toBe(false);
      expect(revokedAfterAction.revoked_at).toBeTruthy();
      const recordedRevokedAt = revokedAfterAction.revoked_at;

      // 3. Restore the OLDER snapshot S1 (which had the credential as active)
      const recoverRes = await request(app)
        .post('/api/v1/system/snapshots/recover')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ snapshot_id: olderSnapshotId });
      expect(recoverRes.status).toBe(200);
      expect(recoverRes.body.recovered).toBe(true);
      expect(recoverRes.body.newer_revocations_preserved).toBeGreaterThanOrEqual(1);

      // 4. Verify credential REMAINS revoked with revocation timestamp & metadata preserved
      const postRecoverCred = store.credentials.find((c) => c.id === activeCred.id)!;
      expect(postRecoverCred.is_active).toBe(false);
      expect(postRecoverCred.revoked_at).toBe(recordedRevokedAt);
      expect(postRecoverCred.revocation_reason).toBe(revokeReason);

      // Verify Security Gateway STILL rejects the revoked credential after recovery
      const postRecoverEval = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: targetAgentId,
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Adversarial reuse of revoked credential after recovery',
          request_id: `REQ-POST-REC-REV-${Date.now()}`,
        },
        secret
      );
      expect(postRecoverEval.decision).toBe('DENY');

      // Verify unified integrity remains intact after recovery
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      expect(integrity.overall_status).toBe('INTACT');
      expect(integrity.valid).toBe(true);
    });

    it('prevents an older snapshot from reactivating agents suspended or deactivated AFTER snapshot creation', async () => {
      const suspendTargetId = 'AGT-FIN-001';
      const deactivateTargetId = 'AGT-HR-001';
      expect(store.agents.find((a) => a.id === suspendTargetId)?.status).toBe('ACTIVE');
      expect(store.agents.find((a) => a.id === deactivateTargetId)?.status).toBe('ACTIVE');

      // 1. Create snapshot S1 while both agents are ACTIVE
      const snapRes = await request(app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ notes: 'Pre-suspension/deactivation snapshot' });
      expect(snapRes.status).toBe(201);
      const olderSnapshotId = snapRes.body.snapshot_id as string;

      // 2. Suspend AGT-FIN-001 and deactivate AGT-HR-001 AFTER snapshot S1
      const suspendRes = await request(app)
        .patch(`/api/v1/agents/${suspendTargetId}`)
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ status: 'SUSPENDED' });
      expect(suspendRes.status).toBe(200);

      const deactivateRes = await request(app)
        .patch(`/api/v1/agents/${deactivateTargetId}`)
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ status: 'DEACTIVATED' });
      expect(deactivateRes.status).toBe(200);

      // Also revoke a permission & disable a destination after snapshot S1
      const activePerm = store.permissions.find((p) => p.status === 'ACTIVE');
      if (activePerm) {
        activePerm.status = 'REVOKED';
        activePerm.revoked_at = new Date().toISOString();
      }
      const activeDest = store.destinations.find((d) => d.status === 'ACTIVE');
      if (activeDest) {
        activeDest.status = 'DISABLED';
      }

      // 3. Restore the OLDER snapshot S1
      const recoverRes = await request(app)
        .post('/api/v1/system/snapshots/recover')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ snapshot_id: olderSnapshotId });
      expect(recoverRes.status).toBe(200);
      expect(recoverRes.body.recovered).toBe(true);
      expect(recoverRes.body.newer_suspensions_preserved).toBeGreaterThanOrEqual(2);

      // 4. Verify BOTH agents remain suspended/deactivated and other newer controls stay enforced
      expect(store.agents.find((a) => a.id === suspendTargetId)?.status).toBe('SUSPENDED');
      expect(store.agents.find((a) => a.id === deactivateTargetId)?.status).toBe('DEACTIVATED');
      if (activePerm) {
        expect(store.permissions.find((p) => p.id === activePerm.id)?.status).toBe('REVOKED');
      }
      if (activeDest) {
        expect(
          store.destinations.find((d) => d.destination_id === activeDest.destination_id)?.status
        ).toBe('DISABLED');
      }

      // Confirm Gateway denies both suspended and deactivated agents after recovery
      const finSecret = store.demoSandboxSecrets.get(suspendTargetId)!;
      const finEval = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: suspendTargetId,
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Suspended agent probe after older snapshot restore',
          request_id: `REQ-SUSP-POST-REC-${Date.now()}`,
        },
        finSecret
      );
      expect(finEval.decision).toBe('DENY');

      const hrSecret = store.demoSandboxSecrets.get(deactivateTargetId)!;
      const hrEval = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: deactivateTargetId,
          resource: 'EMPLOYEE_DB',
          action: 'read',
          purpose: 'Deactivated agent probe after older snapshot restore',
          request_id: `REQ-DEACT-POST-REC-${Date.now()}`,
        },
        hrSecret
      );
      expect(hrEval.decision).toBe('DENY');
    });

    it('leaves ALL active security state unchanged when snapshot recovery fails validation', async () => {
      const targetAgentId = 'AGT-FIN-001';
      const activeCred = store.credentials.find(
        (c) => c.agent_id === targetAgentId && c.is_active
      )!;
      const snap = RecoverySnapshotService.createSnapshot(
        store,
        'super-admin',
        'PROCESS_LOCAL_RAM'
      );

      // Apply security actions AFTER snapshot
      const suspendRes = await request(app)
        .patch(`/api/v1/agents/${targetAgentId}`)
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ status: 'SUSPENDED' });
      expect(suspendRes.status).toBe(200);

      const revokeRes = await request(app)
        .post(`/api/v1/agents/${targetAgentId}/credentials/${activeCred.id}/revoke`)
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ reason: 'Active revocation before failed recovery' });
      expect(revokeRes.status).toBe(200);

      const revokedAtBefore = store.credentials.find((c) => c.id === activeCred.id)!.revoked_at;
      const policyCountBefore = store.policies.length;

      // Attempt recovery with corrupted snapshot digest -> must fail closed (422)
      const corrupted = structuredClone(snap);
      corrupted.snapshot_digest = '0'.repeat(64);
      const failRes = await request(app)
        .post('/api/v1/system/snapshots/recover')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({ snapshot: corrupted });
      expect(failRes.status).toBe(422);
      expect(failRes.body.recovered).toBe(false);
      expect(failRes.body.persistence_status).toBe('RECOVERY_FAILED');

      // Active security state MUST remain completely untouched
      expect(store.agents.find((a) => a.id === targetAgentId)?.status).toBe('SUSPENDED');
      const credAfter = store.credentials.find((c) => c.id === activeCred.id)!;
      expect(credAfter.is_active).toBe(false);
      expect(credAfter.revoked_at).toBe(revokedAtBefore);
      expect(store.policies.length).toBe(policyCountBefore);
    });
  });

  // =========================================================================
  // 3. Role Assignment Persistence, Restart Survival & Custom Claims Precedence
  // =========================================================================
  describe('3. Remediation #3 — Authoritative Role Persistence & Stale Custom Claim Defeat', () => {
    it('prevents an old/stale custom claim from restoring privileges after a SUPER_ADMIN role downgrade (immediately AND after server restart)', async () => {
      // Initially no Firestore user doc for uid-stale-claim: custom claim fallback grants SUPER_ADMIN
      const beforeDowngrade = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-stale-claim-admin');
      expect(beforeDowngrade.status).toBe(200);
      expect(beforeDowngrade.body.rbac_role).toBe('SUPER_ADMIN');

      // SUPER_ADMIN downgrades uid-stale-claim to VIEWER (persisted to authoritative Firestore store)
      const downgradeRes = await request(app)
        .patch('/api/v1/users/uid-stale-claim/role')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({
          role: 'VIEWER',
          email: 'former-admin@trustfabric.local',
          reason: 'Immediate privilege revocation after offboarding',
        });
      expect(downgradeRes.status).toBe(200);
      expect(downgradeRes.body.rbac_role).toBe('VIEWER');
      expect(downgradeRes.body.durable_across_restart).toBe(true);
      expect(downgradeRes.body.audit_record_id).toBeTruthy();

      // Immediately: presenting the OLD JWT (still carrying rbac_role:'SUPER_ADMIN' & admin:true) is downgraded to VIEWER
      const immediateMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-stale-claim-admin');
      expect(immediateMe.status).toBe(200);
      expect(immediateMe.body.rbac_role).toBe('VIEWER');

      const immediateAudit = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer tok-stale-claim-admin');
      expect(immediateAudit.status).toBe(403);

      // Simulate FULL SERVER RESTART: wipe process-local RAM role override map & instantiate brand-new app/store
      clearOperatorRoleOverridesForTests();
      const restarted = createSecurityApiApp({ seed: true });

      // After restart: presenting the SAME stale JWT MUST STILL resolve to VIEWER via Firestore authoritative store!
      const afterRestartMe = await request(restarted.app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-stale-claim-admin');
      expect(afterRestartMe.status).toBe(200);
      expect(afterRestartMe.body.rbac_role).toBe('VIEWER');

      const afterRestartSnap = await request(restarted.app)
        .post('/api/v1/system/snapshots')
        .set('Authorization', 'Bearer tok-stale-claim-admin')
        .send({ notes: 'Stale claim replay after restart' });
      expect(afterRestartSnap.status).toBe(403);
    });

    it('persists SUPER_ADMIN role assignments across server restarts via Firestore REST and fails closed (503) when durable persistence is unavailable', async () => {
      // Part A: Assign SECURITY_ANALYST to uid-restart-target via SUPER_ADMIN Firebase token
      const assignRes = await request(app)
        .patch('/api/v1/users/uid-restart-target/role')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({
          role: 'SECURITY_ANALYST',
          email: 'target-restart@trustfabric.local',
          reason: 'SOC analyst onboarding',
        });
      expect(assignRes.status).toBe(200);
      expect(assignRes.body.rbac_role).toBe('SECURITY_ANALYST');
      expect(assignRes.body.role_persistence_status).toBe('FIRESTORE_REST_PERSISTED');
      expect(assignRes.body.durable_across_restart).toBe(true);
      expect(assignRes.body.audit_record_id).toBeTruthy();

      // Simulate FULL SERVER RESTART (RAM cleared)
      clearOperatorRoleOverridesForTests();
      const restarted = createSecurityApiApp({ seed: true });

      // Verify assigned role survived server restart on both /auth/me, protected routes, and GET /users/:uid
      const meAfterRestart = await request(restarted.app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-restart-target');
      expect(meAfterRestart.status).toBe(200);
      expect(meAfterRestart.body.rbac_role).toBe('SECURITY_ANALYST');

      const incidentsAfterRestart = await request(restarted.app)
        .get('/api/v1/phantomnet/incidents')
        .set('Authorization', 'Bearer tok-restart-target');
      expect(incidentsAfterRestart.status).toBe(200);

      const policyAfterRestart = await request(restarted.app)
        .post('/api/v1/policies')
        .set('Authorization', 'Bearer tok-restart-target')
        .send({
          name: 'Analyst cannot write policy',
          description: 'Forbidden',
          subject_role: 'ANY',
          action_scope: 'read',
          resource_classification: 'PUBLIC',
          condition_expression: 'true',
          effect: 'DENY',
        });
      expect(policyAfterRestart.status).toBe(403);

      const userGetAfterRestart = await request(restarted.app)
        .get('/api/v1/users/uid-restart-target')
        .set('Authorization', 'Bearer tok-bootstrap-super');
      expect(userGetAfterRestart.status).toBe(200);
      expect(userGetAfterRestart.body.rbac_role).toBe('SECURITY_ANALYST');
      expect(userGetAfterRestart.body.role_source).toBe('FIRESTORE_AUTHORITATIVE');

      // Part B: Fail-closed (503) when Firestore REST persistence fails — MUST NOT mutate RAM role
      setUserRolePersistenceWriterForTests(async () => {
        throw new Error('Simulated Firestore 503 outage');
      });
      const failAssign = await request(restarted.app)
        .patch('/api/v1/users/uid-fail-target/role')
        .set('Authorization', 'Bearer tok-bootstrap-super')
        .send({
          role: 'SECURITY_ADMIN',
          reason: 'Must fail closed on Firestore error',
        });
      expect(failAssign.status).toBe(503);
      expect(failAssign.body.persisted).toBe(false);
      expect(failAssign.body.durable_across_restart).toBe(false);
      expect(failAssign.body.role_persistence_status).toBe('FAILED_CLOSED');
      expect(failAssign.body.audit_record_id).toBeTruthy();

      // Confirm uid-fail-target was NOT silently promoted in RAM
      const targetMeAfterFailure = await request(restarted.app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer tok-fail-target');
      expect(targetMeAfterFailure.status).toBe(200);
      expect(targetMeAfterFailure.body.rbac_role).toBe('VIEWER');

      // Part C: Fail-closed (503) when called with non-Firebase HMAC session (no Firebase token for Firestore REST)
      const hmacLogin = await request(restarted.app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: getConfig().adminKey });
      expect(hmacLogin.status).toBe(200);

      const hmacRoleAssign = await request(restarted.app)
        .patch('/api/v1/users/uid-fail-target/role')
        .set('Authorization', `Bearer ${hmacLogin.body.token}`)
        .send({
          role: 'AUDITOR',
          reason: 'HMAC session has no durable Firestore token',
        });
      expect(hmacRoleAssign.status).toBe(503);
      expect(hmacRoleAssign.body.error_code).toBe('DURABLE_ROLE_PERSISTENCE_UNAVAILABLE');
      expect(hmacRoleAssign.body.durable_across_restart).toBe(false);
    });
  });
});
