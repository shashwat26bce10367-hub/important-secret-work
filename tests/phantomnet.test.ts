import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { generateAgentSecret } from '../server/security/credentials.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { AuditService } from '../server/services/auditService.ts';
import {
  mapScoreToSeverity,
  PhantomNetService,
} from '../server/services/phantomNetService.ts';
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

describe('TRUSTFABRIC Phase 5 — PHANTOMNET Threat Detection, Deception & Response Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    resetRateLimitersForTests();
    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'valid-admin-firebase-token') {
        return {
          uid: 'uid-admin-pn',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'valid-user-firebase-token') {
        return {
          uid: 'uid-user-pn',
          email: 'analyst@example.com',
          email_verified: true,
        };
      }
      throw new Error('Invalid token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-admin-pn' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
  });

  it('1. Decoy access creates threat event, incident, alert, and increments decoy hit_count', async () => {
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
    const decoyBefore = store.decoys.find(
      (d) => d.resource_code === 'FINANCE_DECOY_LEDGER'
    )!;
    expect(decoyBefore.hit_count).toBe(0);

    const gwRes = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Probe decoy financial ledger',
        request_id: 'REQ-PN-DECOY-01',
      });

    expect(gwRes.status).toBe(200);
    expect(gwRes.body.decision).toBe('DENY');
    expect(gwRes.body.risk_level).toBe('CRITICAL');
    expect(gwRes.body.policy_triggered).toBe('POL-DECOY');
    expect(gwRes.body.modules_checked).toContain('PHANTOMNET');
    expect(gwRes.body.module_statuses.PHANTOMNET).toBe('DECOY_TRIPPED');

    const decoyAfter = store.decoys.find(
      (d) => d.resource_code === 'FINANCE_DECOY_LEDGER'
    )!;
    expect(decoyAfter.hit_count).toBe(1);

    expect(store.phantomThreatEvents.length).toBe(1);
    expect(store.phantomThreatEvents[0].signal_type).toBe('DECOY_RESOURCE_ACCESS');
    expect(store.phantomIncidents.length).toBe(1);
    expect(store.phantomIncidents[0].severity).toBe('CRITICAL');
    expect(store.phantomIncidents[0].threat_score).toBe(45);
    expect(
      store.phantomAlerts.some((a) => a.alert_type === 'DECOY_ACCESS')
    ).toBe(true);
  });

  it('2. Valid authorized Finance Agent request produces ZERO false-positive threat events/incidents/alerts', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    const res = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Legitimate daily financial reconciliation',
        request_id: 'REQ-PN-VALID-01',
      });

    expect(res.status).toBe(200);
    expect(res.body.decision).toBe('ALLOW');
    expect(res.body.module_statuses.PHANTOMNET).toBe('VERIFIED_CLEAR');
    expect(store.phantomThreatEvents.length).toBe(0);
    expect(store.phantomIncidents.length).toBe(0);
    expect(store.phantomAlerts.length).toBe(0);
  });

  it('3. Revoked credential usage triggers REVOKED_CREDENTIAL_USE (+35)', async () => {
    const generated = generateAgentSecret('tf_demo');
    store.credentials.push({
      id: 'CRD-TEST-REV-01',
      agent_id: 'AGT-OPS-001',
      key_prefix: generated.keyPrefix,
      salt: generated.salt,
      secret_hash: generated.secretHash,
      is_active: false,
      issued_by: 'test-admin',
      created_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 86400_000).toISOString(),
      revoked_at: new Date().toISOString(),
      revocation_reason: 'Unit test revocation',
    });

    const res = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', generated.rawSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Use explicitly revoked credential',
        request_id: 'REQ-PN-REV-01',
      });

    expect(res.status).toBe(200);
    expect(res.body.decision).toBe('DENY');
    const evt = store.phantomThreatEvents.find(
      (e) => e.signal_type === 'REVOKED_CREDENTIAL_USE'
    );
    expect(evt).toBeDefined();
    expect(evt?.base_weight).toBe(35);
    expect(store.phantomIncidents[0].threat_score).toBe(35);
  });

  it('4. Expired credential usage triggers EXPIRED_CREDENTIAL_USE (+20)', async () => {
    const generated = generateAgentSecret('tf_demo');
    store.credentials.push({
      id: 'CRD-TEST-EXP-01',
      agent_id: 'AGT-OPS-001',
      key_prefix: generated.keyPrefix,
      salt: generated.salt,
      secret_hash: generated.secretHash,
      is_active: true,
      issued_by: 'test-admin',
      created_at: new Date(Date.now() - 86400_000 * 10).toISOString(),
      expires_at: new Date(Date.now() - 60_000).toISOString(),
      revoked_at: null,
      revocation_reason: null,
    });

    const res = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', generated.rawSecret)
      .send({
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose: 'Use expired credential',
        request_id: 'REQ-PN-EXP-01',
      });

    expect(res.status).toBe(200);
    expect(res.body.decision).toBe('DENY');
    const evt = store.phantomThreatEvents.find(
      (e) => e.signal_type === 'EXPIRED_CREDENTIAL_USE'
    );
    expect(evt).toBeDefined();
    expect(evt?.base_weight).toBe(20);
    expect(store.phantomIncidents[0].threat_score).toBe(20);
  });

  it('5. Impersonation attempt triggers IMPERSONATION_ATTEMPT (+40 CRITICAL)', async () => {
    const resSecret = store.demoSandboxSecrets.get('AGT-RES-001')!;
    const res = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', resSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Impersonate Finance Agent using Research Agent key',
        request_id: 'REQ-PN-IMP-01',
      });

    expect(res.status).toBe(200);
    expect(res.body.decision).toBe('DENY');
    const evt = store.phantomThreatEvents.find(
      (e) => e.signal_type === 'IMPERSONATION_ATTEMPT'
    );
    expect(evt).toBeDefined();
    expect(evt?.base_weight).toBe(40);
    expect(evt?.raw_severity).toBe('CRITICAL');
    expect(store.phantomIncidents[0].severity).toBe('CRITICAL');
    expect(store.phantomIncidents[0].threat_score).toBe(40);
  });

  it('6. Repeated unauthorized access probes correlate into ONE active incident (no duplicate incidents)', async () => {
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
    for (let i = 1; i <= 4; i += 1) {
      const res = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', supSecret)
        .send({
          agent_id: 'AGT-SUP-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: `Repeated unauthorized probe #${i}`,
          request_id: `REQ-PN-CORR-${i}`,
        });
      expect(res.body.decision).toBe('DENY');
    }

    expect(store.phantomThreatEvents.length).toBe(4);
    expect(store.phantomIncidents.length).toBe(1);
    expect(store.phantomIncidents[0].related_event_ids.length).toBe(4);
  });

  it('7. Deterministic weights, per-signal caps, window filtering, time decay, and CRITICAL floor preservation', () => {
    const nowMs = Date.now();
    // Insert two decoy hits 60 mins ago? Wait: default window=60m, half-life=30m.
    // Let's test 25 mins ago vs 75 mins ago (outside 60m window)
    store.phantomThreatEvents.push({
      event_id: 'THREAT-OLD-OUT',
      source_event_id: 'SRC-OLD-OUT',
      request_id: 'REQ-OLD-OUT',
      agent_id: 'AGT-SUP-001',
      agent_name: 'Customer Support Agent',
      signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
      source_module: 'GATEWAY',
      resource_code: 'FINANCIAL_DB',
      raw_severity: 'MEDIUM',
      base_weight: 15,
      title: 'Outside window event',
      description: 'Older than window_minutes',
      metadata: {},
      is_demo_data: true,
      created_at: new Date(nowMs - 90 * 60_000).toISOString(),
    });

    // Inject 4 REPEATED_UNAUTHORIZED_ACCESS events inside window (4 * 10 = 40, capped at 30)
    for (let i = 0; i < 4; i += 1) {
      store.phantomThreatEvents.push({
        event_id: `THREAT-CAP-${i}`,
        source_event_id: `SRC-CAP-${i}`,
        request_id: `REQ-CAP-${i}`,
        agent_id: 'AGT-SUP-001',
        agent_name: 'Customer Support Agent',
        signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
        source_module: 'GATEWAY',
        resource_code: 'FINANCIAL_DB',
        raw_severity: 'MEDIUM',
        base_weight: 10,
        title: `Unauthorized probe ${i}`,
        description: 'Inside window',
        metadata: {},
        is_demo_data: true,
        created_at: new Date(nowMs).toISOString(),
      });
    }

    const cappedRisk = PhantomNetService.calculateAgentRisk(
      store,
      'AGT-SUP-001',
      nowMs
    );
    expect(
      cappedRisk.contributing_signals.some((s) => s.event_id === 'THREAT-OLD-OUT')
    ).toBe(false);
    expect(cappedRisk.score).toBe(30); // Capped at per_signal_caps.REPEATED_UNAUTHORIZED_ACCESS = 30
    expect(cappedRisk.severity).toBe('MEDIUM');

    // Half-life time decay check: advance nowMs by 30 mins (1 half-life) => 4 * 5 = 20
    const decayedRisk = PhantomNetService.calculateAgentRisk(
      store,
      'AGT-SUP-001',
      nowMs + 30 * 60_000
    );
    expect(decayedRisk.score).toBe(20);
    expect(decayedRisk.severity).toBe('MEDIUM');

    // CRITICAL floor preservation: an older CRITICAL decoy breach 45 mins ago preserves CRITICAL severity!
    store.phantomThreatEvents.push({
      event_id: 'THREAT-DEC-FLOOR',
      source_event_id: 'SRC-DEC-FLOOR',
      request_id: 'REQ-DEC-FLOOR',
      agent_id: 'AGT-RES-001',
      agent_name: 'Research Agent',
      signal_type: 'DECOY_RESOURCE_ACCESS',
      source_module: 'PHANTOMNET',
      resource_code: 'FINANCE_DECOY_LEDGER',
      raw_severity: 'CRITICAL',
      base_weight: 50,
      title: 'Decoy breach',
      description: 'Decoy hit 45 mins ago',
      metadata: {},
      is_demo_data: true,
      created_at: new Date(nowMs - 45 * 60_000).toISOString(),
    });
    const floorRisk = PhantomNetService.calculateAgentRisk(
      store,
      'AGT-RES-001',
      nowMs
    );
    expect(floorRisk.score).toBeLessThan(70); // decayed numerical weight < 70
    expect(floorRisk.critical_floor_locked).toBe(true);
    expect(floorRisk.severity).toBe('CRITICAL');
  });

  it('8. mapScoreToSeverity enforces exact deterministic thresholds (0-19 LOW, 20-39 MEDIUM, 40-69 HIGH, 70-100 CRITICAL)', () => {
    expect(mapScoreToSeverity(0)).toBe('LOW');
    expect(mapScoreToSeverity(19)).toBe('LOW');
    expect(mapScoreToSeverity(20)).toBe('MEDIUM');
    expect(mapScoreToSeverity(39)).toBe('MEDIUM');
    expect(mapScoreToSeverity(40)).toBe('HIGH');
    expect(mapScoreToSeverity(69)).toBe('HIGH');
    expect(mapScoreToSeverity(70)).toBe('CRITICAL');
    expect(mapScoreToSeverity(100)).toBe('CRITICAL');
  });

  it('9. Duplicate source_event_id does NOT duplicate threat events or inflate risk score', () => {
    const first = PhantomNetService.recordThreatSignal(store, {
      source_event_id: 'DEDUP-EVT-001',
      request_id: 'REQ-DEDUP-1',
      agent_id: 'AGT-FIN-001',
      agent_name: 'Finance Agent',
      signal_type: 'UNAUTHORIZED_CONFIDENTIAL_EXPORT',
      source_module: 'DATASHADOW',
      resource_code: 'FINANCIAL_DB',
      raw_severity: 'HIGH',
      title: 'Unauthorized export',
      description: 'First detection',
    });

    const second = PhantomNetService.recordThreatSignal(store, {
      source_event_id: 'DEDUP-EVT-001',
      request_id: 'REQ-DEDUP-1',
      agent_id: 'AGT-FIN-001',
      agent_name: 'Finance Agent',
      signal_type: 'UNAUTHORIZED_CONFIDENTIAL_EXPORT',
      source_module: 'DATASHADOW',
      resource_code: 'FINANCIAL_DB',
      raw_severity: 'HIGH',
      title: 'Unauthorized export',
      description: 'Duplicate delivery',
    });

    expect(store.phantomThreatEvents.length).toBe(1);
    expect(second.event.event_id).toBe(first.event.event_id);
    expect(second.riskScore.score).toBe(30);
    expect(second.incident.threat_score).toBe(30);
  });

  it('10. Unauthenticated (401) and non-admin (403) access to PHANTOMNET admin routes is strictly blocked & decoys never leaked', async () => {
    const routes = [
      { method: 'get', path: '/api/v1/phantomnet/threats' },
      { method: 'get', path: '/api/v1/phantomnet/incidents' },
      { method: 'get', path: '/api/v1/phantomnet/alerts' },
      { method: 'get', path: '/api/v1/phantomnet/decoys' },
      { method: 'get', path: '/api/v1/phantomnet/analytics' },
      { method: 'get', path: '/api/v1/phantomnet/scoring-config' },
      { method: 'get', path: '/api/v1/phantomnet/containment-policy' },
    ] as const;

    for (const r of routes) {
      const unauth = await request(app)[r.method](r.path);
      expect(unauth.status).toBe(401);

      const nonAdmin = await request(app)
        [r.method](r.path)
        .set('Authorization', 'Bearer valid-user-firebase-token');
      expect(nonAdmin.status).toBe(403);
    }

    // Health is safe and non-sensitive
    const health = await request(app).get('/api/v1/phantomnet/health');
    expect(health.status).toBe(200);
    expect(health.body.status).toBe('ACTIVE');
    expect(health.body.decoys).toBeUndefined();

    // Public resource catalog MUST NEVER leak decoys
    const dsResources = await request(app).get('/api/v1/datashadow/resources');
    expect(dsResources.status).toBe(200);
    expect(
      dsResources.body.resources.some(
        (res: { is_decoy?: boolean; code?: string }) =>
          res.is_decoy || String(res.code).includes('DECOY')
      )
    ).toBe(false);
  });

  it('11. Manual containment suspends agent, revokes creds when requested, records action, and rejects duplicate containment (409)', async () => {
    const adminToken = await getAdminBearer(app);
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Trigger incident before manual containment',
        request_id: 'REQ-PN-CONTAIN-PREP',
      });

    const incId = store.phantomIncidents[0].incident_id;
    const containRes = await request(app)
      .post(`/api/v1/phantomnet/incidents/${incId}/contain`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        reason: 'Confirmed malicious canary interaction.',
        revoke_credentials: true,
        duration_minutes: 60,
      });

    expect(containRes.status).toBe(200);
    expect(containRes.body.agent.status).toBe('SUSPENDED');
    expect(containRes.body.incident.containment_status).toBe('CONTAINED');
    expect(containRes.body.action.action_type).toBe('CONTAIN');
    expect(
      store.credentials.filter((c) => c.agent_id === 'AGT-SUP-001' && c.is_active)
        .length
    ).toBe(0);

    // Duplicate containment blocked with 409
    const dupRes = await request(app)
      .post(`/api/v1/phantomnet/incidents/${incId}/contain`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        reason: 'Duplicate containment attempt',
        revoke_credentials: false,
      });
    expect(dupRes.status).toBe(409);
  });

  it('12. High threat score NEVER auto-suspends an agent unless explicit admin policy is enabled', async () => {
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
    // Trigger multiple high-weight events to drive score >= 70 CRITICAL
    for (let i = 1; i <= 2; i += 1) {
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', finSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'export',
          destination: 'ext-unapproved-drop',
          purpose: `Unapproved export ${i}`,
          request_id: `REQ-PN-NOAUTO-${i}`,
        });
    }
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', finSecret)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Decoy hit with default auto-containment OFF',
        request_id: 'REQ-PN-NOAUTO-DECOY',
      });

    const finAgent = store.agents.find((a) => a.id === 'AGT-FIN-001')!;
    expect(store.phantomIncidents[0].threat_score).toBeGreaterThanOrEqual(70);
    expect(store.phantomIncidents[0].severity).toBe('CRITICAL');
    expect(store.phantomIncidents[0].containment_status).toBe('RECOMMENDED');
    expect(finAgent.status).toBe('ACTIVE'); // NOT auto-suspended!

    // Now enable explicit admin policy auto_contain_on_decoy -> true and verify automatic policy containment
    const adminToken = await getAdminBearer(app);
    const polRes = await request(app)
      .patch('/api/v1/phantomnet/containment-policy')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ auto_contain_on_decoy: true });
    expect(polRes.status).toBe(200);
    expect(polRes.body.auto_contain_on_decoy).toBe(true);

    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;
    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'HR_CANARY_PAYROLL',
        action: 'read',
        purpose: 'Decoy hit with explicit auto-containment enabled',
        request_id: 'REQ-PN-POLICY-AUTO',
      });
    const supAgent = store.agents.find((a) => a.id === 'AGT-SUP-001')!;
    expect(supAgent.status).toBe('SUSPENDED');
  });

  it('13. Controlled recovery/release restores SUSPENDED agent to ACTIVE and updates incident', async () => {
    const adminToken = await getAdminBearer(app);
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Trigger containment then release',
        request_id: 'REQ-PN-REL-PREP',
      });

    const incId = store.phantomIncidents[0].incident_id;
    await request(app)
      .post(`/api/v1/phantomnet/incidents/${incId}/contain`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ reason: 'Suspend for review', revoke_credentials: false });

    const releaseRes = await request(app)
      .post(`/api/v1/phantomnet/incidents/${incId}/release`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        reason: 'Verified benign prompt-injection test; restoring agent.',
        resolve_incident: true,
      });

    expect(releaseRes.status).toBe(200);
    expect(releaseRes.body.agent.status).toBe('ACTIVE');
    expect(releaseRes.body.incident.containment_status).toBe('RELEASED');
    expect(releaseRes.body.incident.status).toBe('RESOLVED');
    expect(releaseRes.body.action.action_type).toBe('RELEASE');
  });

  it('14 & 15. Incidents are non-deletable (403); historical evidence preserved; FALSE_POSITIVE requires resolution_notes', async () => {
    const adminToken = await getAdminBearer(app);
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Generate incident for immutability & FALSE_POSITIVE tests',
        request_id: 'REQ-PN-IMMUT-01',
      });

    const incId = store.phantomIncidents[0].incident_id;

    // DELETE strictly forbidden
    const delRes = await request(app)
      .delete(`/api/v1/phantomnet/incidents/${incId}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(delRes.status).toBe(403);

    // FALSE_POSITIVE without justification fails 422
    const badFpRes = await request(app)
      .patch(`/api/v1/phantomnet/incidents/${incId}`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ status: 'FALSE_POSITIVE' });
    expect(badFpRes.status).toBe(422);

    // FALSE_POSITIVE with justification succeeds 200 and keeps evidence intact
    const okFpRes = await request(app)
      .patch(`/api/v1/phantomnet/incidents/${incId}`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        status: 'FALSE_POSITIVE',
        assigned_to: 'soc-lead',
        resolution_notes: 'Authorized red-team validation exercise.',
      });
    expect(okFpRes.status).toBe(200);
    expect(okFpRes.body.status).toBe('FALSE_POSITIVE');

    const detailRes = await request(app)
      .get(`/api/v1/phantomnet/incidents/${incId}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(detailRes.status).toBe(200);
    expect(detailRes.body.events.length).toBeGreaterThanOrEqual(1);
  });

  it('16. Alert acknowledgement updates state (200) and blocks duplicate acknowledgement (409)', async () => {
    const adminToken = await getAdminBearer(app);
    const supSecret = store.demoSandboxSecrets.get('AGT-SUP-001')!;

    await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', supSecret)
      .send({
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Generate alert',
        request_id: 'REQ-PN-ALT-01',
      });

    const alertId = store.phantomAlerts[0].alert_id;
    const ack1 = await request(app)
      .post(`/api/v1/phantomnet/alerts/${alertId}/acknowledge`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(ack1.status).toBe(200);
    expect(ack1.body.acknowledged).toBe(true);

    const ack2 = await request(app)
      .post(`/api/v1/phantomnet/alerts/${alertId}/acknowledge`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(ack2.status).toBe(409);
  });

  it('17. Delegation misuse, Secure Ingest rejections, Gateway bypass, burst frequency, 3-signal escalation, and SHA-256 audit chain integrity', async () => {
    const adminToken = await getAdminBearer(app);
    const finSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;

    // Out-of-scope delegation failure hook (grant non-delegable perm and try delegating it)
    const finPerm = store.permissions.find(
      (p) => p.agent_id === 'AGT-FIN-001' && !p.delegable
    ) ?? store.permissions.find((p) => p.agent_id === 'AGT-FIN-001')!;
    finPerm.delegable = false;
    const badDelegRes = await request(app)
      .post('/api/v1/agents/AGT-FIN-001/delegate')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        child_agent_id: 'AGT-RES-001',
        permission_ids: [finPerm.id],
        scope: 'Over-scoped attempt',
        expires_in_hours: 12,
      });
    expect(badDelegRes.status).toBe(403);
    expect(
      store.phantomThreatEvents.some(
        (e) => e.signal_type === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'
      )
    ).toBe(true);

    // Secure Ingest unapproved destination + replay rejection hooks
    const ingDeny = await request(app)
      .post('/api/v1/secure-ingest')
      .set('X-Agent-Credential', finSecret)
      .send({
        request_id: 'REQ-PN-ING-01',
        agent_id: 'AGT-FIN-001',
        destination_id: 'DEST-UNREGISTERED-99',
        data_classification: 'CONFIDENTIAL',
        resource_code: 'FINANCIAL_DB',
        payload: { test: true },
        timestamp: new Date().toISOString(),
        nonce: 'nonce-pn-ing-001',
      });
    expect(ingDeny.status).toBe(403);
    expect(
      store.phantomThreatEvents.some(
        (e) =>
          e.source_module === 'SECURE_INGEST' &&
          e.signal_type === 'UNAUTHORIZED_CONFIDENTIAL_EXPORT'
      )
    ).toBe(true);

    // Gateway bypass observation hook
    const bypassRes = await request(app)
      .post('/api/v1/phantomnet/observe-bypass')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        agent_id: 'AGT-RES-001',
        resource_code: 'FINANCIAL_DB',
        detail: 'Simulated direct socket export bypassing gateway',
      });
    expect(bypassRes.status).toBe(201);
    expect(
      store.phantomThreatEvents.some(
        (e) => e.signal_type === 'GATEWAY_BYPASS_ATTEMPT'
      )
    ).toBe(true);

    // Unusual frequency burst + 3 distinct low/medium signals escalation
    store.phantomScoringConfig.frequency_threshold_per_minute = 3;
    const opsSecret = store.demoSandboxSecrets.get('AGT-OPS-001')!;
    for (let i = 1; i <= 3; i += 1) {
      await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', opsSecret)
        .send({
          agent_id: 'AGT-OPS-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: `Burst probe ${i}`,
          request_id: `REQ-PN-BURST-${i}`,
        });
    }
    expect(
      store.phantomThreatEvents.some(
        (e) => e.signal_type === 'UNUSUAL_REQUEST_FREQUENCY'
      )
    ).toBe(true);

    // Verify 3 distinct low/medium signals (base_weight <= 25) trigger LOW_RISK_COMBINATION_ESCALATION
    PhantomNetService.recordThreatSignal(store, {
      source_event_id: 'COMBO-1',
      request_id: 'REQ-C1',
      agent_id: 'AGT-OPS-001',
      agent_name: 'Operations Agent',
      signal_type: 'EXPIRED_CREDENTIAL_USE',
      source_module: 'DELEGATE_ZERO',
      resource_code: 'INTERNAL_DOCUMENTS',
      raw_severity: 'MEDIUM',
      title: 'Expired cred signal',
      description: 'Signal 1 of 3',
    });
    expect(
      store.phantomThreatEvents.some(
        (e) => e.signal_type === 'LOW_RISK_COMBINATION_ESCALATION'
      )
    ).toBe(true);

    // Verify SHA-256 hash chain integrity across all audit events
    const verify = AuditService.verifyAuditChain(store);
    expect(verify.valid).toBe(true);
    expect(verify.brokenAtId).toBeNull();
  });

  it('18. Phase 5 simulation scenarios 1–7 execute end-to-end via POST /api/v1/gateway/simulate', async () => {
    const adminToken = await getAdminBearer(app);
    const scenarios = [
      'phantom-scenario-1-decoy',
      'phantom-scenario-2-revoked',
      'phantom-scenario-3-impersonation',
      'phantom-scenario-4-repeated-unauth',
      'phantom-scenario-5-exfiltration',
      'phantom-scenario-6-gateway-bypass',
      'phantom-scenario-7-suspended',
    ] as const;

    for (const sc of scenarios) {
      const res = await request(app)
        .post('/api/v1/gateway/simulate')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ scenario_id: sc });
      expect(res.status).toBe(200);
      expect(res.body.decision).toBe('DENY');
      expect(res.body.modules_checked).toContain('PHANTOMNET');
    }

    const analyticsRes = await request(app)
      .get('/api/v1/phantomnet/analytics')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(analyticsRes.status).toBe(200);
    expect(analyticsRes.body.total_threat_events).toBeGreaterThanOrEqual(7);
    expect(analyticsRes.body.total_incidents).toBeGreaterThanOrEqual(3);
    expect(analyticsRes.body.total_decoy_hits).toBeGreaterThanOrEqual(1);
  });
});
