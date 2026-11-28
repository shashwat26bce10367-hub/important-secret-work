/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import http from 'node:http';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { createSecurityApiApp } from '../server/app.ts';
import { getConfig, validateConfigSecurity } from '../server/config.ts';
import {
  issueAdminSessionToken,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import {
  DistributedRateLimitEngine,
  extractSafeClientIp,
} from '../server/security/distributedRateLimit.ts';
import {
  computeRequestFingerprint,
  DistributedReplayProtectionEngine,
} from '../server/security/distributedReplay.ts';
import { getSecurityHardeningStatus } from '../server/security/hardeningStatusService.ts';
import {
  AwsKmsProvider,
  GoogleCloudKmsProvider,
  KmsSecurityError,
  LocalDevKmsProvider,
  setKmsProviderForTests,
} from '../server/security/kmsProvider.ts';
import {
  recordFailedAuthenticationAttempt,
  resetMfaEnforcementStateForTests,
  revokeOperatorSessions,
  verifyPrivilegedMfaAccess,
} from '../server/security/mfaEnforcement.ts';
import {
  isPrivateOrReservedIp,
  OutboundSecurityError,
  safeOutboundFetch,
  setOutboundDnsResolverForTests,
  setOutboundTransportForTests,
} from '../server/security/outboundGuard.ts';
import {
  InMemoryRedisClusterAdapter,
  setRedisAdapterForTests,
} from '../server/security/redisClient.ts';
import { SecurityTelemetryService } from '../server/security/securityTelemetryService.ts';
import { attachAgentRealtimeWebSocketServer } from '../server/services/agentRuntime/agentRealtimeWebSocketServer.ts';
import {
  RedisBackedDurableQueueProvider,
  setDurableQueueForTests,
} from '../server/services/agentRuntime/durableQueueAdapter.ts';
import {
  buildHardenedDockerRunArgs,
  resolveConfinedWorkspacePath,
  SandboxExecutionWorker,
  validateSandboxArguments,
} from '../server/services/aiSecurity/sandboxExecutionWorker.ts';
import { SecureToolExecutionGateway } from '../server/services/aiSecurity/secureToolExecutionGateway.ts';
import { DataShadowService } from '../server/services/dataShadowService.ts';
import {
  decryptRecoverySnapshot,
  encryptRecoverySnapshot,
  RecoverySnapshotService,
} from '../server/services/recoverySnapshotService.ts';

const SAVED_ENV = { ...process.env };

function restoreEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (!(key in SAVED_ENV)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, SAVED_ENV);
}

describe('TrustFabric Nexus — Master Enterprise Security Hardening Suite', () => {
  beforeEach(() => {
    restoreEnv();
    setRedisAdapterForTests(null);
    setKmsProviderForTests(null);
    setDurableQueueForTests(null);
    setFirebaseTokenVerifierForTests(null);
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    resetMfaEnforcementStateForTests();
    SecurityTelemetryService.resetForTests();
    SandboxExecutionWorker.resetForTests();
  });

  afterEach(() => {
    restoreEnv();
    setRedisAdapterForTests(null);
    setKmsProviderForTests(null);
    setDurableQueueForTests(null);
    setFirebaseTokenVerifierForTests(null);
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    resetMfaEnforcementStateForTests();
  });

  // =========================================================================
  // 1. DISTRIBUTED REPLAY PROTECTION (P0)
  // =========================================================================
  describe('1. Distributed Replay Protection Engine (Redis Atomic SET NX PX)', () => {
    it('atomically blocks concurrent replay attacks across multiple simulated backend instances', async () => {
      const sharedRedis = new InMemoryRedisClusterAdapter();
      setRedisAdapterForTests(sharedRedis);

      // Two independent backend node instances sharing one Redis cluster
      const nodeA = new DistributedReplayProtectionEngine();
      const nodeB = new DistributedReplayProtectionEngine();

      const now = Date.now();
      const req = {
        agent_id: 'AGT-REPLAY-01',
        receiver_agent_id: 'AGT-RECEIVER-02',
        message_id: 'MSG-ATOMIC-9001',
        nonce: 'NONCE-ATOMIC-9001-XYZ',
        issued_at: new Date(now - 1000).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        payload_for_fingerprint: { action: 'TRANSFER', amount: 100 },
        nowMs: now,
      };

      const results = await Promise.all([
        nodeA.checkAndRegister(req),
        nodeB.checkAndRegister(req),
        nodeA.checkAndRegister(req),
        nodeB.checkAndRegister(req),
      ]);

      const accepted = results.filter((r) => r.accepted);
      const rejected = results.filter((r) => !r.accepted);
      expect(accepted).toHaveLength(1);
      expect(rejected).toHaveLength(3);
      expect(rejected.every((r) => r.outcome === 'REPLAY_DETECTED' || r.outcome === 'NONCE_ALREADY_USED')).toBe(true);
    });

    it('blocks cross-agent nonce reuse, expired envelopes, future clock skew, and fingerprint tampering', async () => {
      const sharedRedis = new InMemoryRedisClusterAdapter();
      setRedisAdapterForTests(sharedRedis);
      const engine = new DistributedReplayProtectionEngine();
      const now = Date.now();

      const first = await engine.checkAndRegister({
        agent_id: 'AGT-A',
        receiver_agent_id: 'AGT-B',
        message_id: 'MSG-CROSS-1',
        nonce: 'SHARED-NONCE-123456',
        issued_at: new Date(now - 500).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        nowMs: now,
      });
      expect(first.accepted).toBe(true);

      // Different agent attempting to reuse the same nonce
      const crossAgent = await engine.checkAndRegister({
        agent_id: 'AGT-IMPERSONATOR',
        receiver_agent_id: 'AGT-B',
        message_id: 'MSG-CROSS-2',
        nonce: 'SHARED-NONCE-123456',
        issued_at: new Date(now - 500).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        nowMs: now,
      });
      expect(crossAgent.accepted).toBe(false);
      expect(crossAgent.outcome).toBe('CROSS_AGENT_NONCE_REUSE');

      // Expired envelope
      const expired = await engine.checkAndRegister({
        agent_id: 'AGT-A',
        message_id: 'MSG-EXP-1',
        nonce: 'NONCE-EXP-123456',
        issued_at: new Date(now - 120_000).toISOString(),
        expires_at: new Date(now - 1000).toISOString(),
        nowMs: now,
      });
      expect(expired.accepted).toBe(false);
      expect(expired.outcome).toBe('MESSAGE_EXPIRED');

      // Future skew beyond 300s
      const futureSkew = await engine.checkAndRegister({
        agent_id: 'AGT-A',
        message_id: 'MSG-FUT-1',
        nonce: 'NONCE-FUT-123456',
        issued_at: new Date(now + 900_000).toISOString(),
        expires_at: new Date(now + 1_200_000).toISOString(),
        nowMs: now,
      });
      expect(futureSkew.accepted).toBe(false);
      expect(futureSkew.outcome).toBe('MESSAGE_NOT_YET_VALID');

      // Tampered request fingerprint
      const legitFp = computeRequestFingerprint({
        agent_id: 'AGT-A',
        message_id: 'MSG-FP-1',
        nonce: 'NONCE-FP-123456',
        issued_at: new Date(now - 500).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        payload: { target: 'SAFE' },
      });
      const tampered = await engine.checkAndRegister({
        agent_id: 'AGT-A',
        message_id: 'MSG-FP-1',
        nonce: 'NONCE-FP-123456',
        issued_at: new Date(now - 500).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        request_fingerprint: legitFp,
        payload_for_fingerprint: { target: 'TAMPERED' },
        nowMs: now,
      });
      expect(tampered.accepted).toBe(false);
      expect(tampered.outcome).toBe('FINGERPRINT_MISMATCH');
    });

    it('fails closed when Redis experiences an outage in production', async () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      const outageRedis = new InMemoryRedisClusterAdapter();
      outageRedis.setUnavailable(true);
      setRedisAdapterForTests(outageRedis);

      const engine = new DistributedReplayProtectionEngine();
      const now = Date.now();
      const res = await engine.checkAndRegister({
        agent_id: 'AGT-PROD-1',
        message_id: 'MSG-OUTAGE-1',
        nonce: 'NONCE-OUTAGE-1',
        issued_at: new Date(now - 500).toISOString(),
        expires_at: new Date(now + 60_000).toISOString(),
        nowMs: now,
      });

      expect(res.accepted).toBe(false);
      expect(res.outcome).toBe('REPLAY_SERVICE_UNAVAILABLE');
      expect(res.fail_closed).toBe(true);
    });
  });

  // =========================================================================
  // 2. ENTERPRISE KMS & CRYPTOGRAPHIC KEY LIFECYCLE (P0)
  // =========================================================================
  describe('2. Enterprise KMS Abstraction & Key Lifecycle Hardening', () => {
    it('enforces non-exportable Ed25519 signing, algorithm confusion rejection, tenant & owner isolation, and full lifecycle transitions', async () => {
      const kms = new LocalDevKmsProvider();
      setKmsProviderForTests(kms);

      const key1 = await kms.generateKey({
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        actor: 'sec-admin',
      });
      expect(key1.exportable_private_key).toBe(false);
      expect(key1.state).toBe('ACTIVE');
      expect(JSON.stringify(key1)).not.toContain('PRIVATE KEY');

      const payload = Buffer.from('trustfabric-canonical-envelope-v1', 'utf8');
      const sig = await kms.sign({
        key_id: key1.key_id,
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        algorithm: 'ED25519',
        payload,
        actor: 'AGT-KMS-1',
      });

      const verified = kms.verify({
        key_id: key1.key_id,
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        algorithm: 'ED25519',
        payload,
        signature_base64: sig.signature_base64,
      });
      expect(verified.valid).toBe(true);

      // Algorithm confusion attack blocked
      await expect(
        kms.sign({
          key_id: key1.key_id,
          agent_id: 'AGT-KMS-1',
          tenant_id: 'tenant-alpha',
          algorithm: 'RS256' as 'ED25519',
          payload,
          actor: 'attacker',
        })
      ).rejects.toThrow(KmsSecurityError);

      const algConfVerify = kms.verify({
        key_id: key1.key_id,
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        algorithm: 'none',
        payload,
        signature_base64: sig.signature_base64,
      });
      expect(algConfVerify.valid).toBe(false);

      // Cross-tenant and key substitution blocked
      await expect(
        kms.sign({
          key_id: key1.key_id,
          agent_id: 'AGT-KMS-1',
          tenant_id: 'tenant-beta',
          algorithm: 'ED25519',
          payload,
          actor: 'attacker',
        })
      ).rejects.toMatchObject({ code: 'KMS_TENANT_VIOLATION' });

      await expect(
        kms.sign({
          key_id: key1.key_id,
          agent_id: 'AGT-OTHER',
          tenant_id: 'tenant-alpha',
          algorithm: 'ED25519',
          payload,
          actor: 'attacker',
        })
      ).rejects.toMatchObject({ code: 'KMS_OWNERSHIP_VIOLATION' });

      // Zero-downtime rotation: ACTIVE -> PENDING_ROTATION -> ROTATED
      const rotStart = await kms.beginRotation({
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        actor: 'sec-admin',
      });
      expect(rotStart.new_key.version).toBe(2);
      expect(kms.getKeyMetadata(key1.key_id, 'tenant-alpha')?.state).toBe('PENDING_ROTATION');

      await kms.completeRotation({
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        actor: 'sec-admin',
      });
      expect(kms.getKeyMetadata(key1.key_id, 'tenant-alpha')?.state).toBe('ROTATED');

      // Historical verification allowed for ROTATED key, but new signing blocked
      expect(
        kms.verify({
          key_id: key1.key_id,
          agent_id: 'AGT-KMS-1',
          tenant_id: 'tenant-alpha',
          algorithm: 'ED25519',
          payload,
          signature_base64: sig.signature_base64,
          allow_rotated_historical: true,
        }).valid
      ).toBe(true);

      await expect(
        kms.sign({
          key_id: key1.key_id,
          agent_id: 'AGT-KMS-1',
          tenant_id: 'tenant-alpha',
          algorithm: 'ED25519',
          payload,
          actor: 'AGT-KMS-1',
        })
      ).rejects.toMatchObject({ code: 'KMS_KEY_STATE_INVALID' });

      // Compromised key immediately blocked for both sign & verify
      await kms.markCompromised({
        key_id: rotStart.new_key.key_id,
        agent_id: 'AGT-KMS-1',
        tenant_id: 'tenant-alpha',
        reason: 'Suspected host memory exposure',
        actor: 'incident-commander',
      });
      expect(
        kms.getKeyMetadata(rotStart.new_key.key_id, 'tenant-alpha')?.state
      ).toBe('COMPROMISED');
      await expect(
        kms.sign({
          key_id: rotStart.new_key.key_id,
          agent_id: 'AGT-KMS-1',
          tenant_id: 'tenant-alpha',
          algorithm: 'ED25519',
          payload,
          actor: 'AGT-KMS-1',
        })
      ).rejects.toMatchObject({ code: 'KMS_KEY_STATE_INVALID' });
    });

    it('cloud KMS providers report UNCONFIGURED and fail closed when cloud credentials are absent', async () => {
      const gcp = new GoogleCloudKmsProvider();
      const aws = new AwsKmsProvider();
      expect(gcp.isConfigured()).toBe(false);
      expect(aws.isConfigured()).toBe(false);
      expect(gcp.getHealth().status).toBe('UNCONFIGURED');
      expect(aws.getHealth().status).toBe('UNCONFIGURED');
      await expect(
        gcp.generateKey({ agent_id: 'AGT-1', actor: 'admin' })
      ).rejects.toMatchObject({ code: 'KMS_UNCONFIGURED' });
      await expect(
        aws.generateKey({ agent_id: 'AGT-1', actor: 'admin' })
      ).rejects.toMatchObject({ code: 'KMS_UNCONFIGURED' });
    });
  });

  // =========================================================================
  // 3. PRIVILEGED MFA, STEP-UP AUTH & SESSION REVOCATION (P0)
  // =========================================================================
  describe('3. Privileged MFA, Step-Up Auth & Session Revocation', () => {
    it('enforces MFA + fresh step-up auth for SUPER_ADMIN in enforced mode and blocks revoked sessions', async () => {
      process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE = 'enforced';
      process.env.TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED = 'true';
      process.env.TRUSTFABRIC_STEP_UP_MAX_AGE_SECONDS = '300';

      const nowSec = Math.floor(Date.now() / 1000);

      // 1. Missing MFA denied
      const noMfa = await verifyPrivilegedMfaAccess(
        {
          uid: 'admin-1',
          email: 'admin@trustfabric.io',
          rbacRole: 'SUPER_ADMIN',
          authMethod: 'firebase_id_token',
          mfaEnrolled: false,
          secondFactor: null,
          authTimeSeconds: nowSec - 10,
          issuedAtSeconds: nowSec - 10,
        },
        'ROLE_MANAGEMENT',
        { requireStepUpFreshness: true }
      );
      expect(noMfa.allowed).toBe(false);
      expect(noMfa.errorCode).toBe('MFA_REQUIRED');

      // 2. Stale step-up auth_time denied
      const stale = await verifyPrivilegedMfaAccess(
        {
          uid: 'admin-1',
          email: 'admin@trustfabric.io',
          rbacRole: 'SUPER_ADMIN',
          authMethod: 'firebase_id_token',
          mfaEnrolled: true,
          secondFactor: 'totp',
          authTimeSeconds: nowSec - 1200,
          issuedAtSeconds: nowSec - 1200,
        },
        'CRITICAL_ADMIN_ACTION',
        { requireStepUpFreshness: true }
      );
      expect(stale.allowed).toBe(false);
      expect(stale.errorCode).toBe('STEP_UP_AUTH_REQUIRED');

      // 3. Valid fresh TOTP MFA allowed
      const valid = await verifyPrivilegedMfaAccess(
        {
          uid: 'admin-1',
          email: 'admin@trustfabric.io',
          rbacRole: 'SUPER_ADMIN',
          authMethod: 'firebase_id_token',
          mfaEnrolled: true,
          secondFactor: 'totp',
          authTimeSeconds: nowSec - 30,
          issuedAtSeconds: nowSec - 30,
        },
        'CRITICAL_ADMIN_ACTION',
        { requireStepUpFreshness: true }
      );
      expect(valid.allowed).toBe(true);

      // 4. Server-side session revocation immediately invalidates existing tokens
      await revokeOperatorSessions('admin-1', 'incident-commander', 'Compromised workstation');
      const afterRevoke = await verifyPrivilegedMfaAccess(
        {
          uid: 'admin-1',
          email: 'admin@trustfabric.io',
          rbacRole: 'SUPER_ADMIN',
          authMethod: 'firebase_id_token',
          mfaEnrolled: true,
          secondFactor: 'totp',
          authTimeSeconds: nowSec - 30,
          issuedAtSeconds: nowSec - 30,
        },
        'CRITICAL_ADMIN_ACTION',
        { requireStepUpFreshness: true }
      );
      expect(afterRevoke.allowed).toBe(false);
      expect(afterRevoke.statusCode).toBe(401);
      expect(afterRevoke.errorCode).toBe('SESSION_REVOKED');
    });

    it('detects brute-force suspicious login anomalies and emits CRITICAL SIEM telemetry', () => {
      let lastRes = { suspicious: false, recentFailures: 0 };
      for (let i = 0; i < 5; i++) {
        lastRes = recordFailedAuthenticationAttempt({
          principalKey: 'target-admin@trustfabric.io',
          clientIp: `198.51.100.${i + 1}`,
          reason: 'Invalid credentials',
          path: '/api/v1/auth/admin/session',
        });
      }
      expect(lastRes.suspicious).toBe(true);
      const metrics = SecurityTelemetryService.getMetrics();
      expect(metrics.failed_auth_count).toBeGreaterThanOrEqual(5);
      expect(metrics.critical_count).toBeGreaterThanOrEqual(1);
    });
  });

  // =========================================================================
  // 4. ISOLATED AI TOOL EXECUTION SANDBOX (P0)
  // =========================================================================
  describe('4. Isolated AI Tool Sandbox & Escape Prevention', () => {
    it('builds hardened non-root, read-only, cap-dropped, network=none Docker run args with zero privileged or docker.sock mounts', () => {
      const args = buildHardenedDockerRunArgs({
        containerName: 'tf-sbx-test',
        image: 'trustfabric-sandbox-worker:latest',
        workspaceDir: '/tmp/tf-sbx-test',
        seccompProfilePath: SandboxExecutionWorker.getSeccompProfilePath(),
        limits: {
          timeoutMs: 5000,
          memoryMb: 128,
          cpuQuota: 0.25,
          pidsLimit: 32,
          maxOutputBytes: 65536,
          networkPolicy: 'NONE',
        },
        payloadJsonPath: '/tmp/tf-sbx-test/input.json',
      });

      expect(args).toContain('--read-only');
      expect(args).toContain('--user');
      expect(args).toContain('65532:65532');
      expect(args).toContain('--cap-drop=ALL');
      expect(args).toContain('--security-opt=no-new-privileges:true');
      expect(args).toContain('--network=none');
      expect(args).toContain('--memory=128m');
      expect(args).toContain('--cpus=0.25');
      expect(args).toContain('--pids-limit=32');
      expect(args.some((a) => a.includes('--privileged'))).toBe(false);
      expect(args.some((a) => a.includes('docker.sock'))).toBe(false);
    });

    it('blocks command injection, path traversal, /etc/passwd, docker.sock, cloud metadata, private network escape, and privilege escalation', async () => {
      const adversarialPayloads: Array<{ name: string; args: Record<string, unknown>; expectedCode: string }> = [
        { name: 'Command injection', args: { query: 'status; rm -rf /' }, expectedCode: 'COMMAND_INJECTION_BLOCKED' },
        { name: 'Path traversal', args: { file: '../../../etc/hosts' }, expectedCode: 'PATH_TRAVERSAL_BLOCKED' },
        { name: 'Host /etc/passwd', args: { path: '/etc/passwd' }, expectedCode: 'HOST_FILESYSTEM_ACCESS_BLOCKED' },
        { name: 'Docker socket escape', args: { sock: '/var/run/docker.sock' }, expectedCode: 'DOCKER_SOCKET_BLOCKED' },
        { name: 'AWS/GCP metadata endpoint', args: { url: 'http://169.254.169.254/latest/meta-data/' }, expectedCode: 'METADATA_ENDPOINT_BLOCKED' },
        { name: 'Loopback network escape', args: { target: 'http://127.0.0.1:6379/' }, expectedCode: 'NETWORK_ESCAPE_BLOCKED' },
        { name: 'Privilege escalation', args: { flags: '--privileged CAP_SYS_ADMIN' }, expectedCode: 'PRIVILEGE_ESCALATION_BLOCKED' },
      ];

      for (const tc of adversarialPayloads) {
        const res = validateSandboxArguments(tc.args, {
          timeoutMs: 5000,
          memoryMb: 128,
          cpuQuota: 0.25,
          pidsLimit: 32,
          maxOutputBytes: 65536,
          networkPolicy: 'NONE',
        });
        expect(res.allowed, `Expected ${tc.name} to be blocked`).toBe(false);
        expect(res.violations.some((v) => v.code === tc.expectedCode)).toBe(true);
      }

      // Workspace path confinement blocks traversal
      expect(() =>
        resolveConfinedWorkspacePath('/tmp/tf-sbx-confined', '../../etc/passwd')
      ).toThrow(/traversal/i);

      // End-to-end tool gateway Stage 7 blocks command injection in tool arguments
      process.env.TRUSTFABRIC_SEED_DEMO_DATA = 'true';
      const { store } = createSecurityApiApp();
      const agent = store.agents[0];
      const exec = await SecureToolExecutionGateway.executeTool(store, {
        agent_id: agent.id,
        tool_id: 'TOOL-SECURITY-SCAN-READ',
        arguments: { target_scope: 'agents; bash -c id' },
        actor: 'security-tester',
        actor_key: 'uid:security-tester',
        actor_role: 'SUPER_ADMIN',
        actor_has_execute_permission: true,
      });
      expect(['BLOCKED', 'DENIED']).toContain(exec.status);
    });
  });

  // =========================================================================
  // 5. DISTRIBUTED RATE LIMITING & ANTI-XFF SPOOFING (P1)
  // =========================================================================
  describe('5. Distributed Rate Limiting & Abuse Protection', () => {
    it('enforces atomic sliding-window limits across multiple instances sharing Redis and fails closed on Redis outage in production', async () => {
      const sharedRedis = new InMemoryRedisClusterAdapter();
      setRedisAdapterForTests(sharedRedis);

      const limiterA = new DistributedRateLimitEngine();
      const limiterB = new DistributedRateLimitEngine();

      const customPolicy = {
        windowMs: 60_000,
        maxRequests: 3,
        burstAllowance: 0,
        abuseBlockThreshold: 2,
        abuseBlockDurationMs: 30_000,
      };

      const d1 = await limiterA.check({ category: 'auth', clientIp: '203.0.113.10', policyOverride: customPolicy });
      const d2 = await limiterB.check({ category: 'auth', clientIp: '203.0.113.10', policyOverride: customPolicy });
      const d3 = await limiterA.check({ category: 'auth', clientIp: '203.0.113.10', policyOverride: customPolicy });
      const d4 = await limiterB.check({ category: 'auth', clientIp: '203.0.113.10', policyOverride: customPolicy });

      expect(d1.allowed).toBe(true);
      expect(d2.allowed).toBe(true);
      expect(d3.allowed).toBe(true);
      expect(d4.allowed).toBe(false);
      expect(d4.statusCode).toBe(429);

      // Spoofed X-Forwarded-For ignored when trustProxy is disabled
      process.env.TRUSTFABRIC_TRUST_PROXY = 'false';
      const fakeReq = {
        headers: { 'x-forwarded-for': '1.2.3.4' },
        socket: { remoteAddress: '198.51.100.77' },
        ip: '198.51.100.77',
      } as unknown as Parameters<typeof extractSafeClientIp>[0];
      expect(extractSafeClientIp(fakeReq)).toBe('198.51.100.77');

      // Production Redis outage fails closed (503) for sensitive endpoints
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      sharedRedis.setUnavailable(true);
      const outageDecision = await limiterA.check({
        category: 'credentials',
        clientIp: '203.0.113.99',
      });
      expect(outageDecision.allowed).toBe(false);
      expect(outageDecision.statusCode).toBe(503);
    });
  });

  // =========================================================================
  // 6. DURABLE AGENT QUEUE, DISTRIBUTED LOCKS, DLQ & CRASH RECOVERY (P1)
  // =========================================================================
  describe('6. Durable Agent Queue, Locks, Retries, DLQ & Crash Recovery', () => {
    it('deduplicates idempotency keys, enforces distributed locks, retries into DLQ, recovers stalled jobs, and isolates tenants', async () => {
      const redis = new InMemoryRedisClusterAdapter();
      const queue = new RedisBackedDurableQueueProvider(redis);
      setDurableQueueForTests(queue);

      // Idempotency deduplication
      const first = await queue.enqueue({
        idempotency_key: 'idem-job-001',
        tenant_id: 'tenant-1',
        owner_agent_id: 'AGT-1',
        created_by: 'op-1',
        job_type: 'SECURITY_AUDIT',
        payload: { scope: 'all' },
        max_attempts: 2,
        base_backoff_ms: 1,
      });
      const dup = await queue.enqueue({
        idempotency_key: 'idem-job-001',
        tenant_id: 'tenant-1',
        owner_agent_id: 'AGT-1',
        created_by: 'op-1',
        job_type: 'SECURITY_AUDIT',
        payload: { scope: 'all' },
      });
      expect(first.deduplicated).toBe(false);
      expect(dup.deduplicated).toBe(true);
      expect(dup.job.job_id).toBe(first.job.job_id);

      // Cross-tenant job lookup blocked
      expect(await queue.getJob(first.job.job_id, 'tenant-2')).toBeNull();

      // Worker 1 claims job; Worker 2 cannot double-lock; wrong token cannot release
      const claimed = await queue.claimNextJob('worker-1', 5000);
      expect(claimed?.job_id).toBe(first.job.job_id);
      const doubleLock = await queue.acquireLock(first.job.job_id, 'worker-2', 5000);
      expect(doubleLock.acquired).toBe(false);
      expect(await queue.releaseLock(first.job.job_id, 'wrong-token')).toBe(false);

      // Fail attempt 1 -> RETRY_SCHEDULED; fail attempt 2 -> DEAD_LETTERED
      const f1 = await queue.failJob(first.job.job_id, 'worker-1', claimed!.lock_token!, 'Transient 503');
      expect(f1?.status).toBe('RETRY_SCHEDULED');
      await new Promise((r) => setTimeout(r, 80));

      const claimed2 = await queue.claimNextJob('worker-2', 5000);
      expect(claimed2?.attempts).toBe(2);
      const f2 = await queue.failJob(first.job.job_id, 'worker-2', claimed2!.lock_token!, 'Permanent failure');
      expect(f2?.status).toBe('DEAD_LETTERED');

      const dlq = await queue.listDeadLetterJobs('tenant-1');
      expect(dlq.some((j) => j.job_id === first.job.job_id)).toBe(true);

      // Crash recovery re-queues stalled jobs whose lock lease expired
      const crashJob = await queue.enqueue({
        idempotency_key: 'idem-crash-002',
        tenant_id: 'tenant-1',
        owner_agent_id: 'AGT-1',
        created_by: 'op-1',
        job_type: 'CONTAINMENT',
        payload: {},
        max_attempts: 3,
      });
      const crashedClaim = await queue.claimNextJob('crashed-worker', 50);
      expect(crashedClaim?.status).toBe('RUNNING');
      const recovered = await queue.recoverStalledJobs(Date.now() + 10_000);
      expect(recovered.some((j) => j.job_id === crashJob.job.job_id)).toBe(true);
    });
  });

  // =========================================================================
  // 7. CENTRALIZED SIEM TELEMETRY, SSRF, DATASHADOW, WS & DR HARDENING (P1/P2)
  // =========================================================================
  describe('7. SIEM Telemetry, SSRF, DataShadow Upload, WebSocket & DR Encryption', () => {
    it('redacts secrets/PII in SIEM events, supports ack/escalate/export, and serves hardening status API', async () => {
      const evt = SecurityTelemetryService.record({
        category: 'DATA_LEAKAGE_ATTEMPT',
        severity: 'HIGH',
        source_module: 'TEST_SUITE',
        actor: 'agent-x',
        summary: 'Blocked leak containing SSN 123-45-6789 and Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig',
        metadata: { api_key: 'sk-live-secret-should-not-appear', note: 'AKIAIOSFODNN7EXAMPLE' },
      });

      expect(evt.summary).not.toContain('123-45-6789');
      expect(evt.summary).toContain('[REDACTED_SSN]');
      expect(evt.metadata.api_key).toBe('[REDACTED]');
      expect(String(evt.metadata.note)).toContain('[REDACTED_AWS_KEY]');

      const { app } = createSecurityApiApp();
      const adminToken = issueAdminSessionToken('sec-tester', 3600, 'SUPER_ADMIN');

      const hardeningRes = await request(app)
        .get('/api/v1/security/hardening-status')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(hardeningRes.status).toBe(200);
      expect(hardeningRes.body.controls.distributed_replay).toBeDefined();
      expect(hardeningRes.body.controls.kms_key_lifecycle).toBeDefined();
      expect(hardeningRes.body.controls.privileged_mfa).toBeDefined();
      expect(hardeningRes.body.controls.sandbox_isolation).toBeDefined();

      const telemetryRes = await request(app)
        .get('/api/v1/intelligence/telemetry')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(telemetryRes.status).toBe(200);
      expect(telemetryRes.body.events.length).toBeGreaterThanOrEqual(1);

      const ackRes = await request(app)
        .post(`/api/v1/intelligence/telemetry/${evt.event_id}/acknowledge`)
        .set('Authorization', `Bearer ${adminToken}`);
      expect(ackRes.status).toBe(200);
      expect(ackRes.body.acknowledged).toBe(true);

      const csvRes = await request(app)
        .get('/api/v1/intelligence/telemetry/export?format=csv')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(csvRes.status).toBe(200);
      expect(csvRes.text).toContain(evt.event_id);

      const snapshotStatus = await getSecurityHardeningStatus();
      expect(snapshotStatus.controls.siem_telemetry.status).toBe('OPERATIONAL');
    });

    it('blocks IPv6 NAT64/reserved SSRF targets, DNS timeout, and malicious file uploads', async () => {
      expect(isPrivateOrReservedIp('64:ff9b::127.0.0.1')).toBe(true);
      expect(isPrivateOrReservedIp('100::1')).toBe(true);
      expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
      expect(isPrivateOrReservedIp('::ffff:10.0.0.5')).toBe(true);
      expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);

      // DNS resolution timeout fails closed
      setOutboundDnsResolverForTests(
        () => new Promise(() => {
          // intentionally never resolves
        })
      );
      await expect(
        safeOutboundFetch(
          'https://firestore.googleapis.com/v1/test',
          {},
          { timeoutMs: 40 }
        )
      ).rejects.toThrow(OutboundSecurityError);

      // DataShadow DLP redacts secrets & PII
      const dlp = DataShadowService.inspectSensitiveContent(
        'Contact alice@corp.io SSN 123-45-6789 key AKIAIOSFODNN7EXAMPLE'
      );
      expect(dlp.classification).toBe('RESTRICTED');
      expect(dlp.redacted_text).not.toContain('123-45-6789');
      expect(dlp.redacted_text).not.toContain('AKIAIOSFODNN7EXAMPLE');

      // Secure file upload blocks path traversal, executables, MIME spoofing, and oversized payloads
      expect(
        DataShadowService.validateSecureFileUpload({
          filename: '../../evil.sh',
          mimeType: 'text/plain',
          sizeBytes: 128,
          tenantId: 'tenant-1',
        }).allowed
      ).toBe(false);

      expect(
        DataShadowService.validateSecureFileUpload({
          filename: 'invoice.pdf',
          mimeType: 'application/pdf',
          sizeBytes: 256,
          magicBytes: Buffer.from([0x7f, 0x45, 0x4c, 0x46]), // ELF binary spoofed as PDF
          tenantId: 'tenant-1',
        }).allowed
      ).toBe(false);

      expect(
        DataShadowService.validateSecureFileUpload({
          filename: 'clean-report.pdf',
          mimeType: 'application/pdf',
          sizeBytes: 2048,
          magicBytes: Buffer.from('%PDF-1.7'),
          tenantId: 'tenant-1',
        }).allowed
      ).toBe(true);
    });

    it('rejects cross-origin WebSocket upgrades from untrusted origins (CSWSH defense)', async () => {
      const { app, store } = createSecurityApiApp();
      const server = http.createServer(app);
      const wsCtl = attachAgentRealtimeWebSocketServer(server, store);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;

      try {
        const statusCode = await new Promise<number>((resolve, reject) => {
          const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/agent-runtime`, {
            headers: { Origin: 'https://evil-attacker.example' },
          });
          ws.on('unexpected-response', (_req, res) => {
            resolve(res.statusCode ?? 0);
          });
          ws.on('open', () => {
            ws.close();
            resolve(101);
          });
          ws.on('error', (err) => {
            // Only reject if unexpected-response didn't already fire
            if (!err.message.includes('403')) reject(err);
          });
        });
        expect(statusCode).toBe(403);
      } finally {
        await wsCtl.shutdown('test cleanup');
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });

    it('encrypts/decrypts DR recovery snapshots with AES-256-GCM, rejects tampering, and validates production config strictly', () => {
      const { store } = createSecurityApiApp();
      const snap = RecoverySnapshotService.createSnapshot(store, 'dr-tester', 'PROCESS_LOCAL_RAM');
      const strongKey = crypto.randomBytes(32).toString('hex');

      const encrypted = encryptRecoverySnapshot(snap, strongKey);
      expect(encrypted.algorithm).toBe('AES-256-GCM');
      expect(encrypted.secrets_stripped).toBe(true);

      const restored = decryptRecoverySnapshot(encrypted, strongKey);
      expect(restored.snapshot_id).toBe(snap.snapshot_id);
      expect(restored.snapshot_digest).toBe(snap.snapshot_digest);

      // Tampered ciphertext rejected
      const tampered = {
        ...encrypted,
        ciphertext_base64: Buffer.from('corrupted-ciphertext-bytes').toString('base64'),
      };
      expect(() => decryptRecoverySnapshot(tampered, strongKey)).toThrow();

      // Wrong key rejected
      expect(() =>
        decryptRecoverySnapshot(encrypted, crypto.randomBytes(32).toString('hex'))
      ).toThrow();

      // Production config validation rejects insecure wildcard CORS or invalid Redis scheme
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = 'A-Strong-Random-Production-Admin-Key-999999!';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'A-Strong-Random-Production-Session-Secret-999999!';
      process.env.TRUSTFABRIC_CORS_ORIGINS = '*';
      expect(() => validateConfigSecurity(getConfig())).toThrow(/wildcard/i);

      process.env.TRUSTFABRIC_CORS_ORIGINS = 'https://nexus.trustfabric.io';
      process.env.TRUSTFABRIC_REDIS_URL = 'http://not-redis:6379';
      expect(() => validateConfigSecurity(getConfig())).toThrow(/redis:\/\//i);
    });
  });
});
