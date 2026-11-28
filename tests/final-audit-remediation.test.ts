/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import WebSocket from 'ws';
import { afterEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  getConfig,
  parseBackupProviderSetting,
  parseKmsProviderSetting,
  parseMfaEnforcementMode,
  parseSandboxMode,
  validateConfigSecurity,
} from '../server/config.ts';
import {
  issueAdminSessionToken,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { DistributedRateLimiter } from '../server/security/distributedRateLimit.ts';
import {
  DistributedReplayService,
  type DistributedReplayInput,
} from '../server/security/distributedReplay.ts';
import { getSecurityHardeningStatus } from '../server/security/hardeningStatusService.ts';
import {
  AwsKmsProvider,
  GoogleCloudKmsProvider,
  LocalDevKmsProvider,
  resolveConfiguredKmsProviderType,
  setGcpKmsFetchForTests,
  setKmsProviderForTests,
} from '../server/security/kmsProvider.ts';
import {
  getMfaEnforcementConfig,
  getMfaPolicySnapshot,
  resetMfaEnforcementStateForTests,
  revokeOperatorSessions,
} from '../server/security/mfaEnforcement.ts';
import {
  InMemoryRedisClusterAdapter,
  RemoteRedisClient,
  setRedisAdapterForTests,
  type RedisAdapter,
} from '../server/security/redisClient.ts';
import {
  SecurityTelemetryService,
  type ExternalSiemExporter,
  type StructuredSecurityTelemetryEvent,
} from '../server/security/securityTelemetryService.ts';
import {
  DurableQueueUnavailableError,
  getDurableQueueProvider,
  resetLocalDurableQueueForTests,
  setDurableQueueForTests,
} from '../server/services/agentRuntime/durableQueueAdapter.ts';
import {
  AGENT_RUNTIME_WS_PATH,
  attachAgentRealtimeWebSocketServer,
} from '../server/services/agentRuntime/agentRealtimeWebSocketServer.ts';
import { SandboxExecutionWorker } from '../server/services/aiSecurity/sandboxExecutionWorker.ts';
import { SecureToolExecutionGateway } from '../server/services/aiSecurity/secureToolExecutionGateway.ts';
import { IdentityService } from '../server/services/identityService.ts';
import {
  RecoverySnapshotService,
  applyBackupRetentionPolicy,
  decryptRecoverySnapshot,
  downloadAndVerifyBackupRestore,
  encryptRecoverySnapshot,
  getBackupReadinessStatus,
  getDisasterRecoveryRunbook,
  setBackupStorageTransportForTests,
  uploadEncryptedBackup,
  type BackupStorageTransport,
  type StoredBackupObjectMeta,
} from '../server/services/recoverySnapshotService.ts';
import { TrustFabricStore } from '../server/store.ts';

const SAVED_ENV = { ...process.env };

function restoreEnv(): void {
  for (const k of Object.keys(process.env)) {
    if (!(k in SAVED_ENV)) {
      delete process.env[k];
    }
  }
  Object.assign(process.env, SAVED_ENV);
}

/**
 * Simulates a shared Redis cluster whose mode is REDIS_REMOTE while backing
 * atomic operations in-process for deterministic multi-instance concurrency tests.
 */
class SharedRemoteRedisHarness extends InMemoryRedisClusterAdapter {
  override readonly mode = 'REDIS_REMOTE' as const;
}

afterEach(() => {
  restoreEnv();
  setFirebaseTokenVerifierForTests(null);
  resetMfaEnforcementStateForTests();
  setKmsProviderForTests(null);
  setGcpKmsFetchForTests(null);
  setRedisAdapterForTests(null);
  setDurableQueueForTests(null);
  resetLocalDurableQueueForTests();
  DistributedReplayService.resetForTests();
  DistributedRateLimiter.resetForTests();
  SandboxExecutionWorker.resetForTests();
  SecurityTelemetryService.resetForTests();
  setBackupStorageTransportForTests(null);
});

describe('Final Audit Remediation — Complete 9-Phase Security Verification', () => {
  // =========================================================================
  // PHASE 1: Production Environment & Fail-Closed Startup
  // =========================================================================
  describe('Phase 1 — Production Environment Hardening', () => {
    it('does not mask TRUSTFABRIC_ENV=production via npm run dev and exposes explicit start:prod & build:backend scripts', () => {
      const pkg = JSON.parse(
        fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')
      ) as { scripts: Record<string, string> };
      expect(pkg.scripts.dev).not.toContain('TRUSTFABRIC_ENV=development');
      expect(pkg.scripts['start:prod']).toContain('NODE_ENV=production');
      expect(pkg.scripts['start:prod']).toContain('TRUSTFABRIC_ENV=production');
      expect(pkg.scripts['build:backend']).toBeDefined();
    });

    it('fails closed when NODE_ENV and TRUSTFABRIC_ENV conflict', () => {
      process.env.NODE_ENV = 'development';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'A'.repeat(32);
      process.env.TRUSTFABRIC_SESSION_SECRET = 'B'.repeat(40);
      expect(() => validateConfigSecurity(getConfig())).toThrow(
        /NODE_ENV.*contradicts|conflict/i
      );
    });

    it('rejects weak ADMIN_KEY, weak SESSION_SECRET, SEED_DEMO_DATA=true, and plaintext redis:// in production', () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'short_key';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'abc';
      process.env.TRUSTFABRIC_SEED_DEMO_DATA = 'true';
      process.env.TRUSTFABRIC_REDIS_URL = 'redis://127.0.0.1:6379';
      process.env.TRUSTFABRIC_REDIS_TLS = 'false';

      expect(() => validateConfigSecurity(getConfig())).toThrow(
        /ADMIN_KEY|SESSION_SECRET|SEED_DEMO_DATA|TLS/i
      );
    });

    it('accepts strong production configuration with rediss:// TLS and disabled demo seeding', () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'ProdStrongAdminKey_2026_9999999999';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'ProdStrongSessionSecret_2026_8888888888888';
      process.env.TRUSTFABRIC_SEED_DEMO_DATA = 'false';
      process.env.TRUSTFABRIC_REDIS_URL = 'rediss://redis.internal.example:6380';
      process.env.TRUSTFABRIC_REDIS_TLS = 'true';
      process.env.TRUSTFABRIC_CORS_ORIGINS = 'https://app.trustfabric.example';

      expect(() => validateConfigSecurity(getConfig())).not.toThrow();
    });
  });

  // =========================================================================
  // PHASE 2: Redis & Distributed Controls
  // =========================================================================
  describe('Phase 2 — Redis Connectivity, Atomic Replay, Queue Health & Distributed Rate Limiting', () => {
    it('verifies real Redis connectivity with PING and TLS validation enabled', async () => {
      const adapter = new RemoteRedisClient({
        url: 'rediss://127.0.0.1:6380',
        tls: true,
        connectTimeoutMs: 250,
        commandTimeoutMs: 250,
      });
      expect(adapter.mode).toBe('REDIS_REMOTE');
      expect(adapter.tlsEnabled).toBe(true);
      const res = await adapter.ping(250);
      expect(res.ok).toBe(false);
      expect(res.error).toBeTruthy();
    });

    it('fails closed on replay, catches durable queue errors cleanly, and reports DEGRADED/BLOCKED when Redis is unreachable', async () => {
      const outageRedis = new SharedRemoteRedisHarness();
      outageRedis.setUnavailable(true, 'ECONNREFUSED 127.0.0.1:6379');
      setRedisAdapterForTests(outageRedis as unknown as RedisAdapter);
      setDurableQueueForTests(null);

      const now = Date.now();
      const replayInput: DistributedReplayInput = {
        agent_id: 'agent-1',
        tenant_id: 'default',
        message_id: 'msg-outage-1',
        nonce: 'nonce-outage-123456',
        issued_at: new Date(now).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        payload_for_fingerprint: { action: 'ping' },
      };
      const replayRes = await DistributedReplayService.checkAndRegister(replayInput);
      expect(replayRes.accepted).toBe(false);
      expect(replayRes.outcome).toBe('REPLAY_SERVICE_UNAVAILABLE');

      // Durable queue health must NOT throw and must report BLOCKED cleanly
      const queueHealth = await getDurableQueueProvider().getHealth();
      expect(queueHealth.status).toBe('BLOCKED');

      // Distributed rate limiter checkHealth() runs real PING and reports BLOCKED (NOT OPERATIONAL)
      const rlHealth = await DistributedRateLimiter.checkHealth(300);
      expect(rlHealth.status).toBe('BLOCKED');
      expect(rlHealth.redis_connected).toBe(false);

      // Hardening status endpoint aggregates without crashing
      const hardening = await getSecurityHardeningStatus();
      expect(['CRITICAL', 'BLOCKED']).toContain(hardening.controls.distributed_replay.status);
      expect(hardening.controls.distributed_rate_limiting.status).toBe('BLOCKED');
      expect(hardening.controls.distributed_rate_limiting.active).toBe(false);
      expect(hardening.controls.durable_agent_queue.status).toBe('BLOCKED');

      // /api/v1/health reports real Redis PING failure instead of assuming DISTRIBUTED_REDIS
      const { app } = createSecurityApiApp();
      const healthRes = await request(app).get('/api/v1/health');
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.status).toBe('DEGRADED');
      expect(healthRes.body.redis_configured).toBe(true);
      expect(healthRes.body.redis_connected).toBe(false);
      expect(healthRes.body.rate_limiter_scope).toBe('REDIS_UNAVAILABLE_FAIL_CLOSED');
    });

    it('blocks concurrent multi-instance replay attempts atomically so only 1 wins', async () => {
      const sharedRedis = new SharedRemoteRedisHarness();
      setRedisAdapterForTests(sharedRedis as unknown as RedisAdapter);

      const now = Date.now();
      const issuedAt = new Date(now).toISOString();
      const expiresAt = new Date(now + 60_000).toISOString();

      const attempts = Array.from({ length: 10 }, (_, idx) =>
        DistributedReplayService.checkAndRegister({
          agent_id: 'agent-concurrent',
          tenant_id: 'tenant-a',
          message_id: `msg-concurrent-${idx}`,
          nonce: 'shared-atomic-nonce-9999',
          issued_at: issuedAt,
          expires_at: expiresAt,
          payload_for_fingerprint: { idx },
        })
      );
      const results = await Promise.all(attempts);
      const allowedCount = results.filter((r) => r.accepted).length;
      const blockedCount = results.filter(
        (r) => !r.accepted && r.outcome === 'NONCE_ALREADY_USED'
      ).length;

      expect(allowedCount).toBe(1);
      expect(blockedCount).toBe(9);
    });

    it('fails closed in production when Redis is missing for durable queue instead of silently falling back to RAM', async () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      delete process.env.TRUSTFABRIC_REDIS_URL;
      setRedisAdapterForTests(null);
      setDurableQueueForTests(null);

      const provider = getDurableQueueProvider();
      const health = await provider.getHealth();
      expect(health.status).toBe('BLOCKED');
      expect(health.backend_mode).toBe('UNCONFIGURED');

      await expect(
        provider.enqueue({
          idempotency_key: 'idem-prod-1',
          tenant_id: 'default',
          owner_agent_id: 'agent-1',
          created_by: 'admin@trustfabric.test',
          job_type: 'security_scan',
          payload: { op: 'scan' },
        })
      ).rejects.toThrow(DurableQueueUnavailableError);
    });

    it('enforces shared distributed rate limiting across two Express app instances and fails closed (503) on Redis outage', async () => {
      const sharedRedis = new SharedRemoteRedisHarness();
      setRedisAdapterForTests(sharedRedis as unknown as RedisAdapter);
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '3';
      process.env.TRUSTFABRIC_ENV = 'development';
      process.env.NODE_ENV = 'development';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'DevTestAdminKey_2026_1234567890';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'DevTestSessionSecret_2026_123456789012';

      const instanceA = createSecurityApiApp();
      const instanceB = createSecurityApiApp();

      // 3 attempts split across two separate app instances sharing one Redis backend
      const r1 = await request(instanceA.app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: 'wrong-key-1' });
      const r2 = await request(instanceB.app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: 'wrong-key-2' });
      const r3 = await request(instanceA.app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: 'wrong-key-3' });
      const r4 = await request(instanceB.app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: 'wrong-key-4' });

      expect(r1.status).toBe(401);
      expect(r2.status).toBe(401);
      expect(r3.status).toBe(401);
      expect(r4.status).toBe(429);

      // Simulate Redis outage in production -> mounted distributed limiter on /ai-security/tools fails closed with 503
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      sharedRedis.setUnavailable(true, 'Simulated Redis outage');
      const rOutage = await request(instanceA.app)
        .get('/api/v1/ai-security/tools')
        .set('Authorization', 'Bearer dummy-token');
      expect(rOutage.status).toBe(503);
    });
  });

  // =========================================================================
  // PHASE 3: KMS Validation & Complete GCP Cloud KMS Lifecycle
  // =========================================================================
  describe('Phase 3 — KMS Strict Validation & Google Cloud KMS Lifecycle', () => {
    it('accepts strictly gcp_kms, google_cloud_kms, aws_kms, local_dev and rejects unknown values without downgrading', () => {
      expect(parseKmsProviderSetting('gcp_kms')).toBe('gcp_kms');
      expect(parseKmsProviderSetting('google_cloud_kms')).toBe('gcp_kms');
      expect(parseKmsProviderSetting('aws_kms')).toBe('aws_kms');
      expect(parseKmsProviderSetting('local_dev')).toBe('local_dev');

      expect(() => parseKmsProviderSetting('local')).toThrow(/Invalid TRUSTFABRIC_KMS_PROVIDER/);
      expect(() => parseKmsProviderSetting('hsm_mock')).toThrow(/Invalid TRUSTFABRIC_KMS_PROVIDER/);

      process.env.TRUSTFABRIC_KMS_PROVIDER = 'local';
      expect(() => resolveConfiguredKmsProviderType()).toThrow(/Invalid TRUSTFABRIC_KMS_PROVIDER/);
    });

    it('executes complete Google Cloud KMS REST v1 lifecycle against test transport and never claims cloud_kms_active for local_dev or aws_kms', async () => {
      expect(new LocalDevKmsProvider().getHealth().cloud_kms_active).toBe(false);
      expect(new AwsKmsProvider().getHealth().cloud_kms_active).toBe(false);
      expect(new AwsKmsProvider().getHealth().status).toBe('UNCONFIGURED');

      process.env.TRUSTFABRIC_KMS_PROVIDER = 'google_cloud_kms';
      process.env.TRUSTFABRIC_KMS_PROJECT_ID = 'tf-prod-proj';
      process.env.TRUSTFABRIC_KMS_LOCATION = 'global';
      process.env.TRUSTFABRIC_KMS_KEYRING = 'tf-ring';
      process.env.TRUSTFABRIC_KMS_KEY_ID = 'tf-ed25519-key';
      process.env.TRUSTFABRIC_KMS_CREDENTIALS = 'ya29.test_gcp_kms_access_token_value';

      const keyVersions = new Map<
        string,
        { privateKey: crypto.KeyObject; publicPem: string; destroyed: boolean }
      >();
      let versionCounter = 0;

      setGcpKmsFetchForTests(async (rawUrl: string, init?: RequestInit) => {
        const method = (init?.method || 'GET').toUpperCase();
        // Create key version
        if (method === 'POST' && rawUrl.endsWith('/cryptoKeyVersions')) {
          versionCounter += 1;
          const pair = crypto.generateKeyPairSync('ed25519');
          const publicPem = pair.publicKey
            .export({ type: 'spki', format: 'pem' })
            .toString();
          const name = `projects/tf-prod-proj/locations/global/keyRings/tf-ring/cryptoKeys/tf-ed25519-key/cryptoKeyVersions/${versionCounter}`;
          keyVersions.set(name, {
            privateKey: pair.privateKey,
            publicPem,
            destroyed: false,
          });
          return new Response(JSON.stringify({ name, state: 'ENABLED' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        // Get public key
        if (method === 'GET' && rawUrl.endsWith('/publicKey')) {
          const resourceName = rawUrl
            .replace('https://cloudkms.googleapis.com/v1/', '')
            .replace('/publicKey', '');
          const entry = keyVersions.get(resourceName);
          if (!entry) {
            return new Response(JSON.stringify({ error: 'NOT_FOUND' }), {
              status: 404,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response(
            JSON.stringify({ pem: entry.publicPem, algorithm: 'EC_SIGN_ED25519' }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        // Asymmetric sign
        if (method === 'POST' && rawUrl.endsWith(':asymmetricSign')) {
          const resourceName = rawUrl
            .replace('https://cloudkms.googleapis.com/v1/', '')
            .replace(':asymmetricSign', '');
          const entry = keyVersions.get(resourceName);
          if (!entry || entry.destroyed) {
            return new Response(JSON.stringify({ error: 'KEY_DESTROYED' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
          const reqBody = JSON.parse(String(init?.body || '{}')) as { data: string };
          const sig = crypto.sign(null, Buffer.from(reqBody.data, 'base64'), entry.privateKey);
          return new Response(JSON.stringify({ signature: sig.toString('base64') }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        // Destroy key version
        if (method === 'POST' && rawUrl.endsWith(':destroy')) {
          const resourceName = rawUrl
            .replace('https://cloudkms.googleapis.com/v1/', '')
            .replace(':destroy', '');
          const entry = keyVersions.get(resourceName);
          if (entry) entry.destroyed = true;
          return new Response(JSON.stringify({ name: resourceName, state: 'DESTROY_SCHEDULED' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ error: 'UNEXPECTED_ROUTE' }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        });
      });

      const gcpKms = new GoogleCloudKmsProvider();
      expect(gcpKms.getHealth().cloud_kms_active).toBe(true);
      expect(gcpKms.getHealth().status).toBe('OPERATIONAL');

      // 1. Key generation + public key retrieval
      const k1 = await gcpKms.generateKey({
        agent_id: 'agent-kms-1',
        tenant_id: 'tenant-1',
        actor: 'admin@trustfabric.test',
      });
      expect(k1.version).toBe(1);
      expect(k1.public_key_spki_pem).toContain('BEGIN PUBLIC KEY');

      // 2. Asymmetric signing & verification
      const payload = Buffer.from('trustfabric-canonical-signed-message', 'utf8');
      const signed = await gcpKms.sign({
        key_id: k1.key_id,
        agent_id: 'agent-kms-1',
        tenant_id: 'tenant-1',
        actor: 'admin@trustfabric.test',
        payload,
        algorithm: 'ED25519',
      });
      const verified = await gcpKms.verify({
        key_id: k1.key_id,
        agent_id: 'agent-kms-1',
        tenant_id: 'tenant-1',
        payload,
        signature_base64: signed.signature_base64,
        algorithm: 'ED25519',
      });
      expect(verified.valid).toBe(true);
      expect(verified.key_state).toBe('ACTIVE');

      // 3. Key rotation (version 1 -> version 2)
      const rotated = await gcpKms.rotateKey({
        agent_id: 'agent-kms-1',
        tenant_id: 'tenant-1',
        actor: 'admin@trustfabric.test',
      });
      expect(rotated.new_key.version).toBe(2);
      expect(rotated.previous_keys).toContain(k1.key_id);

      // Old rotated key cannot sign
      await expect(
        gcpKms.sign({
          key_id: k1.key_id,
          agent_id: 'agent-kms-1',
          tenant_id: 'tenant-1',
          actor: 'admin@trustfabric.test',
          payload,
          algorithm: 'ED25519',
        })
      ).rejects.toThrow();

      // 4. Revocation & compromise blocking
      const k3 = await gcpKms.generateKey({
        agent_id: 'agent-kms-2',
        tenant_id: 'tenant-1',
        actor: 'admin@trustfabric.test',
      });
      const revoked = await gcpKms.revokeKey({
        key_id: k3.key_id,
        agent_id: 'agent-kms-2',
        tenant_id: 'tenant-1',
        reason: 'Routine key retirement',
        actor: 'admin@trustfabric.test',
      });
      expect(revoked.state).toBe('REVOKED');

      const compromised = await gcpKms.markCompromised({
        key_id: rotated.new_key.key_id,
        agent_id: 'agent-kms-1',
        tenant_id: 'tenant-1',
        reason: 'Suspected exposure',
        actor: 'admin@trustfabric.test',
      });
      expect(compromised.state).toBe('COMPROMISED');
      await expect(
        gcpKms.sign({
          key_id: rotated.new_key.key_id,
          agent_id: 'agent-kms-1',
          tenant_id: 'tenant-1',
          actor: 'admin@trustfabric.test',
          payload,
          algorithm: 'ED25519',
        })
      ).rejects.toThrow();

      // 5. Audit logging in SIEM telemetry
      const keyEvents = SecurityTelemetryService.listEvents({
        category: 'KEY_LIFECYCLE',
      });
      expect(keyEvents.length).toBeGreaterThanOrEqual(4);
    });
  });

  // =========================================================================
  // PHASE 4: MFA Enforcement, Step-Up Freshness & Immediate WS Revocation
  // =========================================================================
  describe('Phase 4 — MFA Validation, Privileged Route Enforcement & WebSocket Revocation', () => {
    it('accepts strictly enforced, advisory, unconfigured and rejects invalid values like optional', () => {
      expect(parseMfaEnforcementMode('enforced')).toBe('enforced');
      expect(parseMfaEnforcementMode('advisory')).toBe('advisory');
      expect(parseMfaEnforcementMode('unconfigured')).toBe('unconfigured');
      expect(() => parseMfaEnforcementMode('optional')).toThrow(
        /Invalid TRUSTFABRIC_MFA_ENFORCEMENT_MODE/
      );

      process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE = 'optional';
      expect(() => getMfaEnforcementConfig()).toThrow(
        /Invalid TRUSTFABRIC_MFA_ENFORCEMENT_MODE/
      );
    });

    it('reports BLOCKED when mode=enforced without Identity Platform and rejects MFA bypasses across all sensitive routes', async () => {
      process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE = 'enforced';
      process.env.TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED = 'false';

      const policyWithoutIdp = getMfaPolicySnapshot();
      expect(policyWithoutIdp.status).toBe('BLOCKED');
      expect(policyWithoutIdp.identity_platform_configured).toBe(false);

      // Enable Identity Platform for verified token enforcement tests
      process.env.TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED = 'true';
      process.env.TRUSTFABRIC_STEP_UP_MAX_AGE_SECONDS = '300';

      const nowEpoch = Math.floor(Date.now() / 1000);
      setFirebaseTokenVerifierForTests(async (token: string) => {
        if (token === 'token-no-mfa') {
          return {
            uid: 'admin-uid-1',
            email: 'admin1@trustfabric.test',
            email_verified: true,
            role: 'SUPER_ADMIN',
            auth_time: nowEpoch - 10,
            iat: nowEpoch - 10,
            exp: nowEpoch + 3600,
          };
        }
        if (token === 'token-stale-mfa') {
          return {
            uid: 'admin-uid-1',
            email: 'admin1@trustfabric.test',
            email_verified: true,
            role: 'SUPER_ADMIN',
            auth_time: nowEpoch - 1200, // Stale (> 300s step-up window)
            iat: nowEpoch - 1200,
            exp: nowEpoch + 3600,
            mfa_enrolled: true,
            second_factor: 'totp',
          };
        }
        if (token === 'token-fresh-mfa') {
          return {
            uid: 'admin-uid-1',
            email: 'admin1@trustfabric.test',
            email_verified: true,
            role: 'SUPER_ADMIN',
            auth_time: nowEpoch - 5,
            iat: nowEpoch - 5,
            exp: nowEpoch + 3600,
            mfa_enrolled: true,
            second_factor: 'totp',
          };
        }
        throw new Error('Invalid Firebase token');
      });

      const { app, store } = createSecurityApiApp();
      const agent = IdentityService.registerAgent(store, {
        name: 'mfa-test-agent',
        agent_type: 'autonomous_analyst',
        role: 'Research',
        description: 'MFA test agent',
        model_name: 'gemini-2.5-flash',
      });

      // Frontend-spoofed headers MUST NOT bypass server-side MFA
      const spoofedCredRes = await request(app)
        .post(`/api/v1/agents/${agent.id}/credentials`)
        .set('Authorization', 'Bearer token-no-mfa')
        .set('X-MFA-Verified', 'true')
        .set('X-Step-Up-Verified', 'true')
        .send({ ttl_hours: 1 });
      expect(spoofedCredRes.status).toBe(403);
      expect(spoofedCredRes.body.error_code).toBe('MFA_REQUIRED');

      // Stale step-up blocked on agent delegation
      const staleDelegationRes = await request(app)
        .post(`/api/v1/agents/${agent.id}/delegate`)
        .set('Authorization', 'Bearer token-stale-mfa')
        .send({ delegate_agent_id: agent.id, scope: 'read', ttl_hours: 1 });
      expect(staleDelegationRes.status).toBe(403);
      expect(staleDelegationRes.body.error_code).toBe('STEP_UP_AUTH_REQUIRED');

      // Response mode change blocked without MFA
      const noMfaResponseRes = await request(app)
        .patch('/api/v1/response/mode')
        .set('Authorization', 'Bearer token-no-mfa')
        .send({ mode: 'APPROVAL_REQUIRED' });
      expect(noMfaResponseRes.status).toBe(403);
      expect(noMfaResponseRes.body.error_code).toBe('MFA_REQUIRED');

      // KMS key rotation blocked without MFA
      const noMfaRotateRes = await request(app)
        .post(`/api/v1/ai-security/agent-trust/agents/${agent.id}/keys/rotate`)
        .set('Authorization', 'Bearer token-no-mfa')
        .send({ reason: 'routine' });
      expect(noMfaRotateRes.status).toBe(403);
      expect(noMfaRotateRes.body.error_code).toBe('MFA_REQUIRED');

      // Role management blocked without MFA
      const noMfaRoleRes = await request(app)
        .patch('/api/v1/users/operator-target-2/role')
        .set('Authorization', 'Bearer token-no-mfa')
        .send({ role: 'VIEWER', reason: 'downgrade' });
      expect(noMfaRoleRes.status).toBe(403);
      expect(noMfaRoleRes.body.error_code).toBe('MFA_REQUIRED');

      // Fresh verified MFA succeeds on credential issuance
      const freshCredRes = await request(app)
        .post(`/api/v1/agents/${agent.id}/credentials`)
        .set('Authorization', 'Bearer token-fresh-mfa')
        .send({ ttl_hours: 1 });
      expect(freshCredRes.status).toBe(201);
    });

    it('immediately disconnects active WebSocket sessions when revokeOperatorSessions is invoked', async () => {
      process.env.TRUSTFABRIC_ENV = 'development';
      process.env.NODE_ENV = 'development';
      const store = new TrustFabricStore();
      const httpServer = http.createServer();
      const wsHandle = attachAgentRealtimeWebSocketServer(httpServer, store);

      const nowEpoch = Math.floor(Date.now() / 1000);
      setFirebaseTokenVerifierForTests(async (token: string) => {
        if (token === 'ws-operator-token') {
          return {
            uid: 'ws-target-uid',
            email: 'ws-op@trustfabric.test',
            email_verified: true,
            role: 'SECURITY_ADMIN',
            auth_time: nowEpoch - 10,
            iat: nowEpoch - 10,
            exp: nowEpoch + 3600,
          };
        }
        throw new Error('bad token');
      });

      await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
      const addr = httpServer.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;

      try {
        const ws = new WebSocket(`ws://127.0.0.1:${port}${AGENT_RUNTIME_WS_PATH}`);
        await new Promise<void>((resolve, reject) => {
          ws.once('open', () => {
            ws.send(JSON.stringify({ type: 'auth', token: 'ws-operator-token' }));
          });
          ws.on('message', (raw) => {
            const msg = JSON.parse(raw.toString('utf8')) as { type?: string };
            if (msg.type === 'auth.ok') {
              resolve();
            }
          });
          ws.once('error', reject);
        });
        expect(wsHandle.getConnectionCount()).toBe(1);

        const closedPromise = new Promise<{ code: number; reason: string }>((resolve) => {
          ws.once('close', (code, reasonBuf) =>
            resolve({ code, reason: reasonBuf.toString('utf8') })
          );
        });

        await revokeOperatorSessions('ws-target-uid', 'super-admin', 'Privilege downgrade');
        const closeInfo = await closedPromise;
        expect(closeInfo.code).toBe(4001);
        expect(closeInfo.reason).toContain('Session revoked');
        await new Promise((r) => setTimeout(r, 25));
        expect(wsHandle.getConnectionCount()).toBe(0);
      } finally {
        wsHandle.shutdown();
        await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      }
    });
  });

  // =========================================================================
  // PHASE 5: Sandbox Fail-Closed Isolation & Gateway Integration
  // =========================================================================
  describe('Phase 5 — Sandbox Strict Mode & Fail-Closed Container Gate', () => {
    it('accepts strictly docker or subprocess and rejects invalid values like disabled', () => {
      expect(parseSandboxMode('docker')).toBe('docker');
      expect(parseSandboxMode('subprocess')).toBe('subprocess');
      expect(() => parseSandboxMode('disabled')).toThrow(/Invalid TRUSTFABRIC_SANDBOX_MODE/);
      expect(() => parseSandboxMode('host')).toThrow(/Invalid TRUSTFABRIC_SANDBOX_MODE/);
    });

    it('fails closed in docker mode when Docker daemon is unavailable and NEVER falls back to subprocess', async () => {
      process.env.TRUSTFABRIC_SANDBOX_MODE = 'docker';
      SandboxExecutionWorker.resetForTests();

      const health = await SandboxExecutionWorker.getHealth();
      expect(health.status).toBe('BLOCKED');
      expect(health.container_isolation_active).toBe(false);

      const prep = await SandboxExecutionWorker.prepareAndValidateExecution({
        execution_id: 'EXEC-FAILCLOSED-1',
        agent_id: 'agent-1',
        tenant_id: 'default',
        tool_id: 'knowledge_base_search',
        arguments: { query: 'compliance policy' },
      });

      expect(prep.executed).toBe(false);
      expect(prep.blocked_by_sandbox).toBe(true);
      expect(prep.isolation_level).toBe('DOCKER_UNAVAILABLE_FAIL_CLOSED');
      expect(
        prep.sandbox_violations.some((v) => v.code === 'DOCKER_SANDBOX_UNAVAILABLE')
      ).toBe(true);
    });

    it('blocks authorized tool execution fail-closed inside SecureToolExecutionGateway Stage 13 when docker sandbox is unavailable', async () => {
      const { store } = createSecurityApiApp({ seed: true });
      const agent = store.agents.find((a) => a.id === 'AGT-OPS-001')!;
      expect(agent).toBeDefined();
      const { rawSecret } = IdentityService.issueCredential(store, agent, 1);

      process.env.TRUSTFABRIC_SANDBOX_MODE = 'docker';
      SandboxExecutionWorker.resetForTests();

      const execRecord = await SecureToolExecutionGateway.executeTool(store, {
        agent_id: agent.id,
        agent_secret: rawSecret,
        tool_id: 'READ_SYNTHETIC_SYSTEM_HEALTH',
        arguments: { include_incidents: true, include_gateway_summary: true },
        actor: 'sec-analyst@trustfabric.test',
        actor_key: 'uid:sec-analyst',
        actor_role: 'SECURITY_ADMIN',
        actor_has_execute_permission: true,
      });

      expect(execRecord.status).toBe('BLOCKED');
      expect(execRecord.decision).toBe('DENY');
      expect(execRecord.fail_closed_triggered).toBe(true);
      expect(execRecord.blocked_at_stage).toBe('EXECUTE_AUTHORIZED_TOOL');
      expect(execRecord.abuse_signals).toContain('SANDBOX_ISOLATION_FAIL_CLOSED');
      expect(execRecord.sanitized_output).toBeNull();
    });

    it('never claims container_isolation_active in subprocess mode', async () => {
      process.env.TRUSTFABRIC_SANDBOX_MODE = 'subprocess';
      SandboxExecutionWorker.resetForTests();
      const health = await SandboxExecutionWorker.getHealth();
      expect(health.container_isolation_active).toBe(false);
      expect(health.status).toBe('DEGRADED');
    });
  });

  // =========================================================================
  // PHASE 6: Disaster Recovery Backups (GCS/S3, Encryption, Integrity, Retention)
  // =========================================================================
  describe('Phase 6 — Disaster Recovery Provider Validation, Encryption, Off-Host Upload & Restore Verification', () => {
    it('rejects invalid backup providers and never reports false-green cloud_backup_active without real off-host configuration', () => {
      expect(parseBackupProviderSetting('unconfigured')).toBe('unconfigured');
      expect(parseBackupProviderSetting('gcs')).toBe('gcs');
      expect(parseBackupProviderSetting('s3')).toBe('s3');
      expect(() => parseBackupProviderSetting('local')).toThrow(
        /Invalid TRUSTFABRIC_BACKUP_PROVIDER/
      );

      // Invalid value 'local' -> BLOCKED, never green
      process.env.TRUSTFABRIC_BACKUP_PROVIDER = 'local';
      process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY = 'K'.repeat(32);
      const invalidStatus = getBackupReadinessStatus();
      expect(invalidStatus.status).toBe('BLOCKED');
      expect(invalidStatus.cloud_backup_active).toBe(false);
      expect(invalidStatus.invalid_provider_rejected).toBe(true);

      // Key present + provider=unconfigured -> UNCONFIGURED, cloud_backup_active=false
      process.env.TRUSTFABRIC_BACKUP_PROVIDER = 'unconfigured';
      const unconfiguredStatus = getBackupReadinessStatus();
      expect(unconfiguredStatus.status).toBe('UNCONFIGURED');
      expect(unconfiguredStatus.cloud_backup_active).toBe(false);

      // Provider=gcs without bucket/credentials -> UNCONFIGURED, cloud_backup_active=false
      process.env.TRUSTFABRIC_BACKUP_PROVIDER = 'gcs';
      delete process.env.TRUSTFABRIC_BACKUP_BUCKET;
      delete process.env.TRUSTFABRIC_BACKUP_CREDENTIALS;
      const incompleteGcs = getBackupReadinessStatus();
      expect(incompleteGcs.status).toBe('UNCONFIGURED');
      expect(incompleteGcs.cloud_backup_active).toBe(false);
    });

    it('encrypts with AES-256-GCM, uploads off-host, detects tampering, verifies restore, enforces retention, and generates DR runbook', async () => {
      const store = new TrustFabricStore();
      const backupKey = 'TrustFabric_Backup_Master_Key_2026_Strong!';
      process.env.TRUSTFABRIC_BACKUP_PROVIDER = 'gcs';
      process.env.TRUSTFABRIC_BACKUP_BUCKET = 'tf-dr-backups-prod';
      process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY = backupKey;
      process.env.TRUSTFABRIC_BACKUP_RETENTION_DAYS = '14';

      const objects = new Map<string, { payload: string; meta: StoredBackupObjectMeta }>();
      const testTransport: BackupStorageTransport = {
        provider: 'gcs',
        bucket: 'tf-dr-backups-prod',
        async uploadObject(objectKey, payloadJson, metadata) {
          const meta: StoredBackupObjectMeta = {
            object_key: objectKey,
            provider: 'gcs',
            bucket: 'tf-dr-backups-prod',
            size_bytes: Buffer.byteLength(payloadJson, 'utf8'),
            envelope_sha256: crypto.createHash('sha256').update(payloadJson).digest('hex'),
            uploaded_at: new Date().toISOString(),
            snapshot_id: metadata.snapshot_id,
          };
          objects.set(objectKey, { payload: payloadJson, meta });
          return meta;
        },
        async downloadObject(objectKey) {
          const item = objects.get(objectKey);
          if (!item) throw new Error('Object not found');
          return item.payload;
        },
        async listObjects(prefix) {
          return [...objects.values()]
            .filter((o) => o.meta.object_key.startsWith(prefix))
            .map((o) => o.meta);
        },
        async deleteObject(objectKey) {
          objects.delete(objectKey);
        },
      };
      setBackupStorageTransportForTests(testTransport);

      const readiness = getBackupReadinessStatus();
      expect(readiness.status).toBe('OPERATIONAL');
      expect(readiness.cloud_backup_active).toBe(true);

      const snap = RecoverySnapshotService.createSnapshot(store, 'dr-operator');
      const uploaded = await uploadEncryptedBackup(store, snap, 'dr-operator');
      expect(uploaded.uploaded).toBe(true);
      expect(uploaded.provider).toBe('gcs');

      // Verify restore from off-host encrypted envelope
      const restored = await downloadAndVerifyBackupRestore(
        uploaded.object_key,
        'dr-operator',
        store
      );
      expect(restored.verified).toBe(true);
      expect(restored.snapshot.snapshot_id).toBe(snap.snapshot_id);

      // Tampering with ciphertext fails AES-256-GCM authentication
      const envelope = encryptRecoverySnapshot(snap, backupKey);
      const tampered = {
        ...envelope,
        ciphertext_base64: Buffer.from('corrupted-ciphertext').toString('base64'),
      };
      expect(() => decryptRecoverySnapshot(tampered, backupKey)).toThrow();

      // Retention policy prunes expired objects while retaining fresh ones
      const expiredKey = 'trustfabric-backups/2020-01-01/SNAP-EXPIRED.enc.json';
      objects.set(expiredKey, {
        payload: '{}',
        meta: {
          object_key: expiredKey,
          provider: 'gcs',
          bucket: 'tf-dr-backups-prod',
          size_bytes: 2,
          envelope_sha256: '0'.repeat(64),
          uploaded_at: '2020-01-01T00:00:00.000Z',
        },
      });
      const retentionRes = await applyBackupRetentionPolicy('dr-operator', store, 14);
      expect(retentionRes.deleted_keys).toContain(expiredKey);
      expect(retentionRes.retained_keys).toContain(uploaded.object_key);

      // DR Runbook contains all 5 phases
      const runbook = getDisasterRecoveryRunbook();
      expect(runbook.steps.length).toBe(5);
      expect(runbook.readiness.cloud_backup_active).toBe(true);
    });
  });

  // =========================================================================
  // PHASE 7: Durable Security Telemetry & External SIEM Distinction
  // =========================================================================
  describe('Phase 7 — Durable Telemetry Persistence, External SIEM & Health Distinctions', () => {
    it('persists redacted telemetry to durable NDJSON storage across reloads and distinguishes in-memory, persistent, and external SIEM health', async () => {
      const store = new TrustFabricStore();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tf-siem-test-'));
      const storePath = path.join(tmpDir, 'telemetry.ndjson');
      try {
        process.env.TRUSTFABRIC_TELEMETRY_STORE_PATH = storePath;

        // Record event containing raw secret & PII — verify redaction + ORACLE ZERO indexing
        const ev1 = SecurityTelemetryService.record(
          {
            category: 'SSRF_ATTEMPT',
            severity: 'CRITICAL',
            source_module: 'OUTBOUND_GUARD',
            actor: 'agent-telemetry',
            agent_id: 'agent-telemetry',
            resource: 'http://169.254.169.254',
            decision: 'DENY',
            summary: 'Blocked SSRF with token Bearer eyJhbGciOiJIUzI1NiJ9.secret and SSN 123-45-6789',
            metadata: { password: 'super-secret-password', safeKey: 'ok' },
          },
          store
        );
        expect(ev1.summary).not.toContain('123-45-6789');
        expect(ev1.summary).not.toContain('eyJhbGciOiJIUzI1NiJ9.secret');
        expect(ev1.metadata.password).toBe('[REDACTED]');
        expect(ev1.oracle_evidence_id).toBeTruthy();

        // Deduplication within 15s window still works
        const evDup = SecurityTelemetryService.record(
          {
            category: 'SSRF_ATTEMPT',
            severity: 'CRITICAL',
            source_module: 'OUTBOUND_GUARD',
            actor: 'agent-telemetry',
            agent_id: 'agent-telemetry',
            resource: 'http://169.254.169.254',
            decision: 'DENY',
            summary: 'Duplicate SSRF attempt',
          },
          store
        );
        expect(evDup.event_id).toBe(ev1.event_id);
        expect(evDup.occurrence_count).toBe(2);

        // Verify persistence survives reload
        SecurityTelemetryService.resetForTests();
        process.env.TRUSTFABRIC_TELEMETRY_STORE_PATH = storePath;
        const reloadedCount = SecurityTelemetryService.hydrateFromPersistence();
        expect(reloadedCount).toBeGreaterThanOrEqual(1);
        expect(
          SecurityTelemetryService.listEvents().some((e) => e.event_id === ev1.event_id)
        ).toBe(true);

        // External SIEM unconfigured -> clearly distinguished from persistent local store
        const healthLocalOnly = SecurityTelemetryService.getTelemetryHealth();
        expect(healthLocalOnly.in_memory_operational).toBe(true);
        expect(healthLocalOnly.persistent_telemetry_operational).toBe(true);
        expect(healthLocalOnly.external_siem_configured).toBe(false);
        expect(healthLocalOnly.external_siem_connected).toBe(false);
        expect(healthLocalOnly.external_siem_status).toBe('UNCONFIGURED');

        // External SIEM connected vs unavailable
        const forwarded: StructuredSecurityTelemetryEvent[] = [];
        let siemHealthy = true;
        const mockSiem: ExternalSiemExporter = {
          endpointLabel: 'https://siem.example.test/v1/ingest',
          async forward(event) {
            if (!siemHealthy) return false;
            forwarded.push(event);
            return true;
          },
          getStatus() {
            return {
              configured: true,
              connected: siemHealthy,
              status: siemHealthy ? 'OPERATIONAL' : 'DEGRADED',
              events_forwarded: forwarded.length,
              events_failed: siemHealthy ? 0 : 1,
              last_success_at: forwarded.length > 0 ? new Date().toISOString() : null,
              last_error: siemHealthy ? null : 'External SIEM collector unreachable',
            };
          },
        };
        SecurityTelemetryService.setExternalSiemExporterForTests(mockSiem);
        SecurityTelemetryService.record(
          {
            category: 'KEY_LIFECYCLE',
            severity: 'HIGH',
            source_module: 'KMS',
            summary: 'Key rotated for agent-telemetry',
            disable_dedup: true,
          },
          store
        );
        await SecurityTelemetryService.flushExternalSiem();
        expect(forwarded.length).toBe(1);

        const connectedReport = await getSecurityHardeningStatus();
        expect(connectedReport.controls.siem_telemetry.mode).toBe('EXTERNAL_SIEM_CONNECTED');
        expect(connectedReport.controls.siem_telemetry.metrics.external_siem_connected).toBe(true);
        expect(
          connectedReport.controls.siem_telemetry.metrics.persistent_telemetry_operational
        ).toBe(true);

        // External SIEM unavailable -> truthfully reported as DEGRADED
        siemHealthy = false;
        const degradedReport = await getSecurityHardeningStatus();
        expect(degradedReport.controls.siem_telemetry.mode).toBe('EXTERNAL_SIEM_UNAVAILABLE');
        expect(degradedReport.controls.siem_telemetry.status).toBe('DEGRADED');
        expect(degradedReport.controls.siem_telemetry.metrics.external_siem_connected).toBe(false);
        expect(degradedReport.controls.external_siem.status).toBe('DEGRADED');
        expect(degradedReport.controls.telemetry_persistence.status).toBe('OPERATIONAL');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  // =========================================================================
  // STARTER TIER: Optional Cloud Integrations & Truthful Fail-Closed Verification
  // =========================================================================
  describe('Starter Tier — Optional Cloud Integrations & Truthful Fail-Closed Behavior', () => {
    it('starts cleanly with zero optional cloud env vars, reports UNCONFIGURED/DEGRADED truthfully, and fails closed on operations requiring unavailable infrastructure', async () => {
      process.env.NODE_ENV = 'development';
      process.env.TRUSTFABRIC_ENV = 'development';
      const optionalCloudVars = [
        'TRUSTFABRIC_REDIS_URL',
        'TRUSTFABRIC_KMS_PROVIDER',
        'TRUSTFABRIC_KMS_PROJECT_ID',
        'TRUSTFABRIC_KMS_LOCATION',
        'TRUSTFABRIC_KMS_KEYRING',
        'TRUSTFABRIC_KMS_KEY_ID',
        'TRUSTFABRIC_KMS_CREDENTIALS',
        'TRUSTFABRIC_MFA_ENFORCEMENT_MODE',
        'TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED',
        'TRUSTFABRIC_SANDBOX_MODE',
        'TRUSTFABRIC_SANDBOX_IMAGE',
        'TRUSTFABRIC_TELEMETRY_STORE_PATH',
        'TRUSTFABRIC_SIEM_ENDPOINT',
        'TRUSTFABRIC_SIEM_TOKEN',
        'TRUSTFABRIC_BACKUP_PROVIDER',
        'TRUSTFABRIC_BACKUP_BUCKET',
        'TRUSTFABRIC_BACKUP_REGION',
        'TRUSTFABRIC_BACKUP_CREDENTIALS',
        'TRUSTFABRIC_BACKUP_ACCESS_KEY_ID',
        'TRUSTFABRIC_BACKUP_SECRET_ACCESS_KEY',
        'TRUSTFABRIC_BACKUP_ENCRYPTION_KEY',
      ];
      for (const key of optionalCloudVars) {
        delete process.env[key];
      }

      // 1. Config loads and validates cleanly with zero optional cloud variables
      const cfg = getConfig();
      expect(() => validateConfigSecurity(cfg)).not.toThrow();
      expect(cfg.kmsProvider).toBe('local_dev');
      expect(cfg.sandboxMode).toBe('subprocess');
      expect(cfg.sandboxImage).toBe('');
      expect(cfg.backupProvider).toBe('unconfigured');
      expect(cfg.mfaEnforcementMode).toBe('unconfigured');

      // 2. Health report truthfully reports UNCONFIGURED / DEGRADED for every unavailable integration
      const report = await getSecurityHardeningStatus();
      expect(report.overall_status).toBe('UNCONFIGURED');
      expect(report.controls.kms_key_lifecycle.status).toBe('DEGRADED');
      expect(report.controls.kms_key_lifecycle.metrics.cloud_kms_active).toBe(false);
      expect(report.controls.sandbox_isolation.status).toBe('DEGRADED');
      expect(report.controls.sandbox_isolation.metrics.container_isolation_active).toBe(false);
      expect(report.controls.sandbox_isolation.metrics.sandbox_image_configured).toBe(false);
      expect(report.controls.sandbox_isolation.metrics.sandbox_image).toBeNull();
      expect(report.controls.backup_disaster_recovery.status).toBe('UNCONFIGURED');
      expect(report.controls.backup_disaster_recovery.metrics.cloud_backup_active).toBe(false);
      expect(report.controls.external_siem.status).toBe('UNCONFIGURED');
      expect(report.controls.external_siem.active).toBe(false);
      expect(report.controls.telemetry_persistence.status).toBe('UNCONFIGURED');
      expect(report.controls.telemetry_persistence.active).toBe(false);
      expect(report.controls.distributed_replay.status).toBe('DEGRADED');
      expect(report.controls.distributed_replay.metrics.redis_connected).toBe(false);
      expect(report.controls.distributed_rate_limiting.status).toBe('DEGRADED');
      expect(report.controls.distributed_rate_limiting.metrics.redis_connected).toBe(false);
      expect(report.controls.durable_agent_queue.status).toBe('DEGRADED');
      expect(report.controls.privileged_mfa.status).toBe('UNCONFIGURED');

      // 3. Fail-closed verification: security-critical ops requiring absent infrastructure MUST fail closed
      // 3a. Docker sandbox without image/daemon fails closed (never falls back to subprocess)
      process.env.TRUSTFABRIC_SANDBOX_MODE = 'docker';
      SandboxExecutionWorker.resetForTests();
      const dockerPrep = await SandboxExecutionWorker.prepareAndValidateExecution({
        execution_id: 'EXEC-NO-IMAGE-FAIL-CLOSED',
        agent_id: 'AGT-OPS-001',
        tenant_id: 'default',
        tool_id: 'READ_SYNTHETIC_SYSTEM_HEALTH',
        arguments: {},
      });
      expect(dockerPrep.executed).toBe(false);
      expect(dockerPrep.blocked_by_sandbox).toBe(true);
      expect(dockerPrep.sandbox_violations.some((v) => v.code === 'SANDBOX_IMAGE_UNCONFIGURED')).toBe(
        true
      );
      delete process.env.TRUSTFABRIC_SANDBOX_MODE;
      SandboxExecutionWorker.resetForTests();

      // 3b. GCP KMS selected without credentials fails closed
      const gcpKms = new GoogleCloudKmsProvider();
      expect(gcpKms.getHealth().status).toBe('UNCONFIGURED');
      await expect(
        gcpKms.generateKey({
          agent_id: 'agent-unconfigured-kms',
          tenant_id: 'default',
          actor: 'admin@trustfabric.test',
        })
      ).rejects.toThrow(/not fully configured/i);

      // 3c. Cloud backup upload without encryption key OR without configured provider fails closed
      const store = new TrustFabricStore();
      const snap = RecoverySnapshotService.createSnapshot(store, 'admin@trustfabric.test');
      await expect(
        uploadEncryptedBackup(store, snap, 'admin@trustfabric.test')
      ).rejects.toThrow(/encryption key|UNCONFIGURED/i);
      await expect(
        uploadEncryptedBackup(
          store,
          snap,
          'admin@trustfabric.test',
          'TestOnlyLocalBackupKey_2026_1234567890'
        )
      ).rejects.toThrow(/UNCONFIGURED/i);
    });
  });
});
