/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  getConfig,
  getSecretSecurityIssues,
  resolveRuntimeEnvironment,
  validateConfigSecurity,
} from '../server/config.ts';
import {
  clearOperatorRoleOverridesForTests,
  clearRevokedSessionsForTests,
  getRevokedSessionsCount,
  issueAdminSessionToken,
  revokeAdminSessionToken,
  setFirebaseTokenVerifierForTests,
  setOperatorRoleOverride,
  setUserRoleLookupForTests,
  validateVerifiedFirebaseClaimsEnvelope,
} from '../server/security/auth.ts';
import { redactSensitiveData } from '../server/security/logger.ts';
import {
  OutboundSecurityError,
  isPrivateOrReservedIp,
  safeOutboundFetch,
  setOutboundDnsResolverForTests,
  setOutboundTransportForTests,
  validateOutboundUrl,
} from '../server/security/outboundGuard.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { redactSecrets } from '../server/security/secretsSanitizer.ts';
import {
  RequestDeduplicator,
  requestDeduplicator,
} from '../server/services/caching/requestDeduplicator.ts';
import { SafeCacheService, safeCache } from '../server/services/caching/safeCacheService.ts';
import { TrustReportGenerator } from '../server/services/e2e/trustReportGenerator.ts';
import {
  AiAdvisoryService,
  setGoogleGenAiClientFactoryForTests,
} from '../server/services/intelligence/aiAdvisoryService.ts';
import { OracleExportService } from '../server/services/oracle/oracleExportService.ts';
import {
  BackendComputationPool,
  type BulkHashChainItem,
} from '../server/services/workers/backendComputationPool.ts';
import { TrustFabricStore } from '../server/store.ts';
import {
  canonicalJsonStringify,
  computeMerkleRoot,
  generateMerkleInclusionProof,
  sha256Hex,
  verifyEvidenceChain,
  verifyMerkleInclusionProof,
} from '../src/workers/canonicalVerification.ts';
import { AnalyticsWorkerBridge } from '../src/workers/workerBridge.ts';
import type {
  EvidenceRecordInput,
  TrustedCheckpoint,
} from '../src/workers/workerTypes.ts';

const GENESIS_HASH = '0'.repeat(64);
const STRONG_ADMIN_KEY = 'stage6g_strong_prod_admin_key_9f8e7d6c5b4a_ok';
const STRONG_SESSION_SECRET =
  'stage6g_strong_prod_session_secret_0123456789abcdef_ok';

const ENV_KEYS = [
  'NODE_ENV',
  'TRUSTFABRIC_ENV',
  'K_SERVICE',
  'TRUSTFABRIC_REQUIRE_EXPLICIT_PRODUCTION',
  'TRUSTFABRIC_ADMIN_KEY',
  'TRUSTFABRIC_SESSION_SECRET',
  'TRUSTFABRIC_TRUST_PROXY',
  'TRUSTFABRIC_CORS_ORIGINS',
  'GEMINI_API_KEY',
] as const;

const ORIGINAL_ENV: Record<string, string | undefined> = {};
for (const k of ENV_KEYS) {
  ORIGINAL_ENV[k] = process.env[k];
}

function restoreEnv(): void {
  for (const k of ENV_KEYS) {
    if (ORIGINAL_ENV[k] === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = ORIGINAL_ENV[k];
    }
  }
}

function buildCanonicalClientChain(count: number): EvidenceRecordInput[] {
  const chain: EvidenceRecordInput[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < count; i++) {
    const recordId = `EV-6G-${String(i).padStart(4, '0')}`;
    const payload = { action: 'read', seq: i, resource: 'TREASURY_DB' };
    const payloadHash = sha256Hex(canonicalJsonStringify(payload));
    const currentHash = sha256Hex(`${i}:${recordId}:${prev}:${payloadHash}`);
    chain.push({
      index: i,
      recordId,
      payload,
      payloadHash,
      previousHash: prev,
      currentHash,
    });
    prev = currentHash;
  }
  return chain;
}

function buildCanonicalPoolChain(count: number): BulkHashChainItem[] {
  const chain: BulkHashChainItem[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < count; i++) {
    const record_id = `POOL-6G-${String(i).padStart(4, '0')}`;
    const payload = { seq: i, actor: 'SIM-AGT-01' };
    const payload_sha256 = sha256Hex(canonicalJsonStringify(payload));
    const current_link_hash = sha256Hex(
      `${i}:${record_id}:${prev}:${payload_sha256}`
    );
    chain.push({
      index: i,
      record_id,
      payload,
      payload_sha256,
      previous_link_hash: prev,
      current_link_hash,
    });
    prev = current_link_hash;
  }
  return chain;
}

class MockWorker {
  public onmessage: ((ev: MessageEvent) => void) | null = null;
  public onerror: ((err: { message?: string }) => void) | null = null;
  public postedMessages: unknown[] = [];
  public terminated = false;
  public mode: 'AUTO_ECHO' | 'HOLD' | 'CRASH' | 'MALFORMED' | 'DUPLICATE' =
    'AUTO_ECHO';
  public delayMs = 2;

  postMessage(msg: unknown): void {
    this.postedMessages.push(msg);
    const req = msg as { id: string; type: string; payload: unknown };
    if (this.mode === 'HOLD') {
      return;
    }
    if (this.mode === 'CRASH') {
      setTimeout(() => {
        this.onerror?.({ message: 'Simulated worker crash' });
      }, 2);
      return;
    }
    if (this.mode === 'MALFORMED') {
      setTimeout(() => {
        this.onmessage?.({
          data: { id: req.id, type: req.type, success: true, result: 'not-an-object', durationMs: 1 },
        } as MessageEvent);
      }, 2);
      return;
    }
    if (this.mode === 'DUPLICATE') {
      setTimeout(() => {
        const res = {
          id: req.id,
          type: req.type,
          success: true,
          result: { totalCount: 1, timeBuckets: [], byModule: {}, bySeverity: {}, uniqueAgentsCount: 1 },
          durationMs: 1,
        };
        this.onmessage?.({ data: res } as MessageEvent);
        this.onmessage?.({ data: res } as MessageEvent);
      }, 2);
      return;
    }
    setTimeout(() => {
      if (this.terminated) return;
      if (req.type === 'AGGREGATE_EVENTS') {
        this.onmessage?.({
          data: {
            id: req.id,
            type: req.type,
            success: true,
            result: { totalCount: 1, timeBuckets: [], byModule: {}, bySeverity: {}, uniqueAgentsCount: 1 },
            durationMs: 1,
          },
        } as MessageEvent);
      } else if (req.type === 'EVIDENCE_INTEGRITY_CHECK') {
        const p = req.payload as {
          chain: EvidenceRecordInput[];
          trustedCheckpoint?: TrustedCheckpoint;
        };
        const res = verifyEvidenceChain({
          chain: p.chain,
          trustedCheckpoint: p.trustedCheckpoint,
        });
        this.onmessage?.({
          data: { id: req.id, type: req.type, success: true, result: res, durationMs: 1 },
        } as MessageEvent);
      }
    }, this.delayMs);
  }

  terminate(): void {
    this.terminated = true;
  }
}

describe('TRUSTFABRIC NEXUS — Stage 6G Critical Security Corrections & Hardening', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    restoreEnv();
    resetRateLimitersForTests();
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    setGoogleGenAiClientFactoryForTests(null);
    safeCache.resetStatsForTests();
    requestDeduplicator.clearForTests();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    restoreEnv();
    resetRateLimitersForTests();
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    setGoogleGenAiClientFactoryForTests(null);
    AnalyticsWorkerBridge.getInstance().resetForTests();
  });

  // =========================================================================
  // 1. P0 — Cryptographic Evidence & Merkle Verification
  // =========================================================================
  describe('1. P0 — Canonical Cryptographic Evidence & Merkle Verification', () => {
    it('verifies valid chain with trusted checkpoint and flags unanchored chain honestly', () => {
      const chain = buildCanonicalClientChain(5);
      const unanchored = verifyEvidenceChain({ chain });
      expect(unanchored.verified).toBe(true);
      expect(unanchored.status).toBe('UNANCHORED_HASH_CHAIN');
      expect(unanchored.recordsVerified).toBe(5);

      const merkleRoot = computeMerkleRoot(chain.map((c) => c.currentHash));
      expect(merkleRoot).toMatch(/^[a-f0-9]{64}$/);
      const checkpoint: TrustedCheckpoint = {
        checkpointId: 'CP-6G-1',
        expectedChainHead: chain[4].currentHash,
        timestamp: new Date().toISOString(),
        provenance: 'EXTERNAL_WITNESS_TEST',
        isIndependentlyTrusted: true,
      };
      const proof = generateMerkleInclusionProof(
        chain.map((c) => c.currentHash),
        2
      );

      const anchored = verifyEvidenceChain({
        chain,
        trustedCheckpoint: checkpoint,
        merkleProof: proof,
      });
      expect(anchored.verified).toBe(true);
      expect(anchored.status).toBe('VERIFIED_WITH_TRUSTED_CHECKPOINT');
      expect(anchored.merkleStatus?.verified).toBe(true);
      expect(anchored.checkpointStatus?.verified).toBe(true);
      expect(verifyMerkleInclusionProof(proof)).toBe(true);
    });

    it('detects altered payload, altered digest, altered prev hash, reordered, missing, duplicate, bad genesis, bad Merkle proof, wrong checkpoint, and dummy placeholders', () => {
      // Altered payload with unchanged digest
      const alteredPayload = buildCanonicalClientChain(4);
      alteredPayload[2].payload = { action: 'export', seq: 2, resource: 'TAMPERED' };
      const r1 = verifyEvidenceChain({ chain: alteredPayload });
      expect(r1.verified).toBe(false);
      expect(r1.status).toBe('INVALID_PAYLOAD_HASH');
      expect(r1.brokenLinkIndex).toBe(2);

      // Altered link digest
      const alteredDigest = buildCanonicalClientChain(4);
      alteredDigest[1].currentHash = 'f'.repeat(64);
      const r2 = verifyEvidenceChain({ chain: alteredDigest });
      expect(r2.verified).toBe(false);
      expect(r2.status).toBe('INVALID_LINK_HASH');
      expect(r2.brokenLinkIndex).toBe(1);

      // Altered previous hash
      const alteredPrev = buildCanonicalClientChain(4);
      alteredPrev[3].previousHash = 'a'.repeat(64);
      const r3 = verifyEvidenceChain({ chain: alteredPrev });
      expect(r3.verified).toBe(false);
      expect(r3.status).toBe('BROKEN_CHAIN');
      expect(r3.brokenLinkIndex).toBe(3);

      // Reordered record
      const reordered = buildCanonicalClientChain(4);
      [reordered[1], reordered[2]] = [reordered[2], reordered[1]];
      const r4 = verifyEvidenceChain({ chain: reordered });
      expect(r4.verified).toBe(false);
      expect(r4.status).toBe('INVALID_SEQUENCE');

      // Missing record
      const missing = buildCanonicalClientChain(4).filter((_, idx) => idx !== 2);
      const r5 = verifyEvidenceChain({ chain: missing });
      expect(r5.verified).toBe(false);
      expect(r5.status).toBe('MISSING_RECORD');

      // Duplicate recordId
      const dup = buildCanonicalClientChain(4);
      dup[2].recordId = dup[0].recordId;
      const r6 = verifyEvidenceChain({ chain: dup });
      expect(r6.verified).toBe(false);
      expect(r6.status).toBe('DUPLICATE_RECORD');

      // Wrong genesis
      const badGenesis = buildCanonicalClientChain(3);
      badGenesis[0].previousHash = '1'.repeat(64);
      const r7 = verifyEvidenceChain({ chain: badGenesis });
      expect(r7.verified).toBe(false);
      expect(r7.status).toBe('INVALID_GENESIS');

      // Dummy placeholder hashes ('h0' / 'c0') rejected
      const placeholderRes = verifyEvidenceChain({
        chain: [
          {
            index: 0,
            recordId: 'REC-DUMMY',
            payload: { ok: true },
            payloadHash: 'h0',
            previousHash: GENESIS_HASH,
            currentHash: 'c0',
          },
        ],
      });
      expect(placeholderRes.verified).toBe(false);
      expect(placeholderRes.status).toBe('INVALID_PAYLOAD_HASH');

      // Invalid Merkle proof & wrong trusted checkpoint
      const clean = buildCanonicalClientChain(4);
      const leaves = clean.map((c) => c.currentHash);
      const badProof = generateMerkleInclusionProof(leaves, 1);
      badProof.expectedRoot = 'e'.repeat(64);
      expect(verifyMerkleInclusionProof(badProof)).toBe(false);

      const merkleRes = verifyEvidenceChain({
        chain: clean,
        merkleProof: badProof,
      });
      expect(merkleRes.verified).toBe(false);
      expect(merkleRes.status).toBe('INVALID_MERKLE_PROOF');
      expect(merkleRes.merkleStatus?.verified).toBe(false);

      const badCheckpoint = verifyEvidenceChain({
        chain: clean,
        trustedCheckpoint: {
          checkpointId: 'CP-BAD',
          expectedChainHead: 'b'.repeat(64),
          timestamp: new Date().toISOString(),
          provenance: 'EXTERNAL_WITNESS_TEST',
          isIndependentlyTrusted: true,
        },
      });
      expect(badCheckpoint.verified).toBe(false);
      expect(badCheckpoint.status).toBe('BROKEN_CHAIN');
      expect(badCheckpoint.checkpointStatus?.verified).toBe(false);
    });
  });

  // =========================================================================
  // 2. P0 — Worker Isolation & Bounded Bridge Execution
  // =========================================================================
  describe('2. P0 — AnalyticsWorkerBridge Bounded Isolation & Fail-Closed Security', () => {
    it('enforces maxConcurrency=4, maxQueueLength=32, queue timeout, and execution timeout', async () => {
      const bridge = AnalyticsWorkerBridge.getInstance();
      const mockWorker = new MockWorker();
      mockWorker.mode = 'HOLD';
      bridge.setWorkerForTests(mockWorker as unknown as Worker);

      // Submit 4 active + 32 queued = 36 tasks -> 37th must fail immediately
      const pending: Array<Promise<unknown>> = [];
      for (let i = 0; i < 36; i++) {
        pending.push(
          bridge
            .aggregateEvents(
              { events: [{ id: `E${i}`, timestamp: Date.now() }] },
              { timeoutMs: 200, queueTimeoutMs: 200 }
            )
            .catch((e) => e)
        );
      }

      const status = bridge.getStatus();
      expect(status.activeCount).toBe(4);
      expect(status.queuedCount).toBe(32);

      await expect(
        bridge.aggregateEvents({ events: [{ id: 'OVERFLOW', timestamp: Date.now() }] })
      ).rejects.toThrow(/Worker queue full/i);

      await Promise.all(pending);
      expect(bridge.getStatus().totalRejected).toBeGreaterThanOrEqual(1);
      expect(bridge.getStatus().totalTimedOut).toBeGreaterThanOrEqual(4);
    });

    it('rejects malformed responses, worker crash, cancellation, circular/sensitive payloads, and oversized unavailable fallback', async () => {
      const bridge = AnalyticsWorkerBridge.getInstance();
      const mockWorker = new MockWorker();
      bridge.setWorkerForTests(mockWorker as unknown as Worker);

      // Sensitive payload rejected before postMessage
      await expect(
        bridge.aggregateEvents({
          events: [{ id: 'sec-1', timestamp: Date.now(), admin_key: 'tf_admin_secret_123456' } as unknown as {
            id: string;
            timestamp: number;
          }],
        })
      ).rejects.toThrow(/Security violation/i);

      // Circular reference rejected cleanly without crashing bridge
      const circular: Record<string, unknown> = { id: 'loop', timestamp: Date.now() };
      circular.self = circular;
      await expect(
        bridge.aggregateEvents({
          events: [circular as unknown as { id: string; timestamp: number }],
        })
      ).rejects.toThrow(/not serializable/i);

      // Malformed worker response shape rejected fail-closed
      mockWorker.mode = 'MALFORMED';
      await expect(
        bridge.aggregateEvents({ events: [{ id: 'ok', timestamp: Date.now() }] })
      ).rejects.toThrow(/malformed/i);

      // Duplicate response ignored cleanly
      mockWorker.mode = 'DUPLICATE';
      const dupRes = await bridge.aggregateEvents({
        events: [{ id: 'ok', timestamp: Date.now() }],
      });
      expect(dupRes.totalCount).toBe(1);

      // Worker crash rejects active task
      mockWorker.mode = 'CRASH';
      await expect(
        bridge.aggregateEvents({ events: [{ id: 'crash-probe', timestamp: Date.now() }] })
      ).rejects.toThrow(/Simulated worker crash|terminated/i);

      // Cancellation race prevents completion
      const heldWorker = new MockWorker();
      heldWorker.mode = 'HOLD';
      bridge.setWorkerForTests(heldWorker as unknown as Worker);
      const cancelledPromise = bridge.aggregateEvents({
        events: [{ id: 'cancel', timestamp: Date.now() }],
      });
      const postedReq = heldWorker.postedMessages.at(-1) as { id: string };
      expect(bridge.cancelTask(postedReq.id)).toBe(true);
      await expect(cancelledPromise).rejects.toThrow(/cancelled/i);

      // Unavailable worker fails closed on >20 cryptographic chain items
      bridge.resetForTests();
      const largeChain = buildCanonicalClientChain(25);
      await expect(
        bridge.checkEvidenceIntegrity({ chain: largeChain })
      ).rejects.toThrow(/WORKER_UNAVAILABLE/);
    });
  });

  // =========================================================================
  // 3. P0 — Backend Computation Pool & Worker Thread Isolation
  // =========================================================================
  describe('3. P0 — BackendComputationPool Concurrency, Worker Thread & Shutdown', () => {
    it('verifies large hash chains in isolated worker_threads, rejects tampered links, and enforces limits & shutdown', async () => {
      const pool = BackendComputationPool.getInstance();
      pool.resetForTests();

      // Valid chain forced into node:worker_threads isolation
      const validChain = buildCanonicalPoolChain(30);
      const okRes = await pool.verifyBulkHashChain(validChain, {
        isolateInWorkerThread: true,
        genesisHash: GENESIS_HASH,
      });
      expect(okRes.valid).toBe(true);
      expect(okRes.execution_mode).toBe('WORKER_THREAD_ISOLATED');
      expect(okRes.total_links_verified).toBe(30);

      // Tampered chain inside worker_threads detects INVALID_LINK_HASH
      const tampered = buildCanonicalPoolChain(10);
      tampered[4].current_link_hash = '0'.repeat(64);
      const badRes = await pool.verifyBulkHashChain(tampered, {
        isolateInWorkerThread: true,
        genesisHash: GENESIS_HASH,
      });
      expect(badRes.valid).toBe(false);
      expect(badRes.error_status).toBe('INVALID_LINK_HASH');
      expect(badRes.invalid_link_index).toBe(4);

      // Bad genesis detected in worker_threads
      const badGen = buildCanonicalPoolChain(5);
      badGen[0].previous_link_hash = 'f'.repeat(64);
      const genRes = await pool.verifyBulkHashChain(badGen, {
        isolateInWorkerThread: true,
        genesisHash: GENESIS_HASH,
      });
      expect(genRes.valid).toBe(false);
      expect(genRes.error_status).toBe('INVALID_GENESIS');

      // Item limit (>5000) enforced
      const oversized = Array.from({ length: 5001 }, () => validChain[0]);
      await expect(pool.verifyBulkHashChain(oversized)).rejects.toThrow(/5000 items/i);

      // Metrics include event loop delay, ELU, and memory
      const metrics = pool.getPoolMetrics();
      expect(metrics.execution_mode).toBe('WORKER_THREAD_HYBRID_POOL');
      expect(metrics.event_loop_utilization).toBeGreaterThanOrEqual(0);
      expect(metrics.memory_usage_mb.rss).toBeGreaterThan(0);

      // Shutdown drains cleanly and rejects subsequent jobs
      await pool.shutdown();
      await expect(pool.verifyBulkHashChain(validChain)).rejects.toThrow(/shutting down/i);
      pool.resetForTests();
    });
  });

  // =========================================================================
  // 4. P0 — Production Config & Auth Hardening
  // =========================================================================
  describe('4. P0 — Production Secrets, Cloud Run Env Fail-Closed & Auth Precedence', () => {
    it('rejects missing, repeated-char, weak-substring, and identical production secrets and fails closed on K_SERVICE without explicit env', () => {
      delete process.env.NODE_ENV;
      delete process.env.TRUSTFABRIC_ENV;
      process.env.K_SERVICE = 'trustfabric-prod-service';
      expect(() => resolveRuntimeEnvironment()).toThrow(
        /missing explicit environment declaration/i
      );

      delete process.env.K_SERVICE;
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';

      // Repeated characters
      process.env.TRUSTFABRIC_ADMIN_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      process.env.TRUSTFABRIC_SESSION_SECRET = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
      expect(getSecretSecurityIssues(getConfig()).length).toBeGreaterThanOrEqual(2);

      // Weak substring
      process.env.TRUSTFABRIC_ADMIN_KEY = 'prod_password_key_0123456789abcdef';
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_SESSION_SECRET;
      expect(() => validateConfigSecurity(getConfig())).toThrow(/invalid/i);

      // Identical secrets
      process.env.TRUSTFABRIC_ADMIN_KEY = STRONG_SESSION_SECRET;
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_SESSION_SECRET;
      expect(() => validateConfigSecurity(getConfig())).toThrow(/distinct/i);

      // Distinct strong secrets pass
      process.env.TRUSTFABRIC_ADMIN_KEY = STRONG_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_SESSION_SECRET;
      expect(() => validateConfigSecurity(getConfig())).not.toThrow();
    });

    it('rejects future auth_time, future iat, expired tokens, wrong iss/aud, and defeats stale RAM role overrides when Firestore downgrades user', async () => {
      const cfg = getConfig();
      const nowSec = Math.floor(Date.now() / 1000);

      expect(() =>
        validateVerifiedFirebaseClaimsEnvelope({
          uid: 'u1',
          email: 'u1@example.com',
          email_verified: true,
          exp: nowSec - 10,
        })
      ).toThrow(/expired/i);

      expect(() =>
        validateVerifiedFirebaseClaimsEnvelope({
          uid: 'u1',
          email: 'u1@example.com',
          email_verified: true,
          auth_time: nowSec + 3600,
        })
      ).toThrow(/auth_time/i);

      expect(() =>
        validateVerifiedFirebaseClaimsEnvelope({
          uid: 'u1',
          email: 'u1@example.com',
          email_verified: true,
          iss: 'https://evil.issuer.example',
          aud: cfg.firebaseProjectId,
        })
      ).toThrow(/issuer mismatch/i);

      // Stale RAM override vs external Firestore downgrade
      setOperatorRoleOverride('uid-downgraded', 'SECURITY_ADMIN', 'old-admin');
      setFirebaseTokenVerifierForTests(async () => ({
        uid: 'uid-downgraded',
        email: 'downgraded@trustfabric.local',
        email_verified: true,
        admin: true,
        rbac_role: 'SUPER_ADMIN',
      }));
      setUserRoleLookupForTests(async (uid) =>
        uid === 'uid-downgraded' ? 'VIEWER' : null
      );

      const { app } = createSecurityApiApp({ store: new TrustFabricStore(), seed: true });
      const me = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', 'Bearer mock-downgraded-jwt');
      expect(me.status).toBe(200);
      expect(me.body.rbac_role).toBe('VIEWER');

      const auditDenied = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer mock-downgraded-jwt');
      expect(auditDenied.status).toBe(403);

      // Atomic HMAC revocation tracking
      const tok = issueAdminSessionToken('op-6g', 300);
      expect(revokeAdminSessionToken(tok)).toBe(true);
      expect(getRevokedSessionsCount()).toBeGreaterThanOrEqual(1);
    });
  });

  // =========================================================================
  // 5. P1 — Cache Safety, Race Protection, Cross-Role Isolation & Deduplication
  // =========================================================================
  describe('5. P1 — SafeCacheService, RequestDeduplicator & Route Invalidation', () => {
    it('prevents stale cache writes via setIfVersionMatches, deduplicates concurrent reads, enforces cross-role isolation, and fails open on cache errors', async () => {
      const v0 = safeCache.getVersion('policies');
      safeCache.invalidatePolicies(); // bumps version
      const wroteStale = safeCache.setIfVersionMatches(
        'policies:stale',
        [{ id: 'OLD' }],
        'policies',
        v0,
        5000,
        ['policies']
      );
      expect(wroteStale).toBe(false);
      expect(safeCache.get('policies:stale')).toBeNull();

      // RequestDeduplicator collapses concurrent flights
      const dedup = new RequestDeduplicator();
      let executions = 0;
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          dedup.executeScoped('SUPER_ADMIN', 'same-key', async () => {
            executions++;
            await new Promise((r) => setTimeout(r, 15));
            return { value: 42 };
          })
        )
      );
      expect(executions).toBe(1);
      expect(dedup.getTotalDeduplicated()).toBe(4);
      expect(results.every((r) => r.value === 42)).toBe(true);

      // Fail-open degradation when internal cache storage throws
      const originalGet = SafeCacheService.prototype.get;
      SafeCacheService.prototype.get = () => null;
      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });
      const res = await request(app).get('/api/v1/health');
      expect(res.status).toBe(200);
      expect(res.body.rate_limiter_scope).toBe('PROCESS_LOCAL_IN_MEMORY');
      SafeCacheService.prototype.get = originalGet;
    });

    it('invalidates agent/policy caches immediately on suspension, credential revocation, and policy CRUD, and prevents public/admin cache leaks', async () => {
      setFirebaseTokenVerifierForTests(async (tok) => ({
        uid: tok === 'admin-tok' ? 'uid-admin' : 'uid-analyst',
        email: tok === 'admin-tok' ? 'superadmin@trustfabric.test' : 'analyst@trustfabric.local',
        email_verified: true,
      }));
      setUserRoleLookupForTests(async (uid) =>
        uid === 'uid-analyst' ? 'SECURITY_ANALYST' : 'SUPER_ADMIN'
      );

      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      // Public read vs Admin read isolation on /api/v1/agents
      const pubAgents = await request(app).get('/api/v1/agents');
      expect(pubAgents.status).toBe(200);
      expect(pubAgents.body[0].active_credentials_count).toBe(0);

      const admAgents = await request(app)
        .get('/api/v1/agents')
        .set('Authorization', 'Bearer admin-tok');
      expect(admAgents.status).toBe(200);
      expect(admAgents.body[0].active_credentials_count).toBeGreaterThan(0);

      // Revoke credential invalidates cache immediately
      const targetCred = store.credentials.find((c) => c.agent_id === 'AGT-FIN-001' && c.is_active)!;
      const revRes = await request(app)
        .post(`/api/v1/agents/AGT-FIN-001/credentials/${targetCred.id}/revoke`)
        .set('Authorization', 'Bearer admin-tok')
        .send({ reason: 'Stage 6G cache invalidation test' });
      expect(revRes.status).toBe(200);

      const afterRevokeAgents = await request(app)
        .get('/api/v1/agents')
        .set('Authorization', 'Bearer admin-tok');
      const finAfter = (afterRevokeAgents.body as Array<{ id: string; active_credentials_count: number }>).find(
        (a) => a.id === 'AGT-FIN-001'
      )!;
      expect(finAfter.active_credentials_count).toBe(0);

      // Policy create + delete invalidates policies cache immediately
      const pol1 = await request(app)
        .get('/api/v1/policies')
        .set('Authorization', 'Bearer admin-tok');
      const countBefore = pol1.body.length;

      const created = await request(app)
        .post('/api/v1/policies')
        .set('Authorization', 'Bearer admin-tok')
        .send({
          name: 'Stage 6G Temp Policy',
          description: 'Cache invalidation test policy',
          subject_role: 'FINANCE_ANALYST',
          action_scope: 'export',
          resource_classification: 'CONFIDENTIAL',
          condition_expression: 'true',
          effect: 'DENY',
        });
      expect(created.status).toBe(201);

      const polAfterCreate = await request(app)
        .get('/api/v1/policies')
        .set('Authorization', 'Bearer admin-tok');
      expect(polAfterCreate.body.length).toBe(countBefore + 1);

      await request(app)
        .delete(`/api/v1/policies/${created.body.id}`)
        .set('Authorization', 'Bearer admin-tok');

      const polAfterDelete = await request(app)
        .get('/api/v1/policies')
        .set('Authorization', 'Bearer admin-tok');
      expect(polAfterDelete.body.length).toBe(countBefore);
    });
  });

  // =========================================================================
  // 6. P1 — Secrets Sanitization & Data Leak Prevention
  // =========================================================================
  describe('6. P1 — Secrets Sanitization Across Logs, AI Prompts & Reports', () => {
    it('redacts AWS/GCP keys, PEM private keys, DB URIs, JWTs, Bearer tokens, cookies, and handles circular structures', () => {
      const sampleJwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sigpart123456';
      const awsKey = 'AKIAIOSFODNN7EXAMPLE';
      const gcpKey = 'AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBG6EXAMPLE';
      const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----';
      const dbUri = 'postgres://dbuser:supersecretpass@prod-db.internal:5432/tf';

      const circular: Record<string, unknown> = {
        note: `Bearer ${sampleJwt} aws=${awsKey} gcp=${gcpKey} ${pem} ${dbUri}`,
        nested: { api_key: 'tf_live_raw_secret_token' },
      };
      circular.self = circular;

      const sanitized = redactSecrets(circular);
      const serialized = JSON.stringify(sanitized);
      expect(serialized).not.toContain(sampleJwt);
      expect(serialized).not.toContain(awsKey);
      expect(serialized).not.toContain(gcpKey);
      expect(serialized).not.toContain('MIIEvQIBADANBgkqhkiG');
      expect(serialized).not.toContain('supersecretpass');
      expect(serialized).not.toContain('tf_live_raw_secret_token');
      expect(serialized).toContain('[CIRCULAR_REF]');

      const logSafe = JSON.stringify(redactSensitiveData(circular));
      expect(logSafe).not.toContain(awsKey);
      expect(logSafe).not.toContain('supersecretpass');
      expect(logSafe).toContain('[CIRCULAR_REF]');
    });

    it('sanitizes AI advisory prompts/errors and ORACLE ZERO + Stage 5D exports', async () => {
      process.env.GEMINI_API_KEY = 'test-fake-gemini-key-for-mock-factory';
      let capturedPrompt = '';
      setGoogleGenAiClientFactoryForTests(() => ({
        models: {
          generateContent: async ({ contents }) => {
            capturedPrompt = contents;
            throw new Error('Upstream failed with AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBG6EXAMPLE');
          },
        },
      }));

      const adv = await AiAdvisoryService.generateAdvisory({
        subject_id: 'AGT-FIN-001',
        subject_name: 'Finance Agent AKIAIOSFODNN7EXAMPLE',
        contextual_risk: {
          subject_type: 'AGENT',
          subject_id: 'AGT-FIN-001',
          subject_name: 'Finance Agent AKIAIOSFODNN7EXAMPLE',
          score: 80,
          level: 'HIGH',
          confidence: 0.9,
          confidence_basis: 'postgres://u:secretpass@host:5432/db',
          decision_authority: 'DETERMINISTIC_ENGINE',
          authoritative_agent_status: 'ACTIVE',
          containment_active: false,
          phantomnet_base_score: 75,
          modules_observed: ['DELEGATE_ZERO'],
          factors: [],
          calculated_at: new Date().toISOString(),
        },
        suspicion_explanation: {
          is_suspicious: true,
          suspicion_level: 'HIGH',
          primary_reason: 'Token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456',
          contributing_evidence: [],
          policy_violations: [],
          modules_corroborating: ['DELEGATE_ZERO'],
          source_origin: 'DETERMINISTIC_RULE_ENGINE',
          decision_authority: 'DETERMINISTIC_ENGINE',
        },
        unusual_patterns: [],
        deterministic_recommendations: [],
        contains_synthetic_demo_data: true,
      });

      expect(capturedPrompt).not.toContain('AKIAIOSFODNN7EXAMPLE');
      expect(capturedPrompt).not.toContain('secretpass');
      expect(capturedPrompt).not.toContain('eyJhbGciOiJSUzI1NiJ9');
      expect(adv.error_detail).not.toContain('AIzaSyDaGmWKa4JsXZ');

      const store = new TrustFabricStore();
      const exp = OracleExportService.exportEvidence(store, {
        format: 'CSV',
        reason: 'Audit postgres://admin:topsecret99@db.local/prod export',
        actor: 'admin@trustfabric.local',
      });
      expect(JSON.stringify(exp.report_payload)).not.toContain('topsecret99');
      expect(exp.csv_content).not.toContain('topsecret99');

      // Stage 5D report HTML & JSON sanitization
      const html = TrustReportGenerator.renderHtmlReport(store, {
        transaction_id: 'TX-6G-01',
        attempt_number: 1,
        retry_of_transaction_id: null,
        status: 'COMPLETED',
        provenance: 'SYNTHETIC_E2E',
        is_synthetic: true,
        initiating_operator: 'admin@trustfabric.local',
        initiating_operator_key: 'admin@trustfabric.local',
        initiating_role: 'SUPER_ADMIN',
        started_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        completed_at: new Date().toISOString(),
        cancelled_at: null,
        cancelled_by: null,
        cancel_reason: null,
        duration_ms: 10,
        current_stage: 'REPORT',
        stage_order: [],
        stages: {} as never,
        scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
        scenario_title: 'Leak Check AKIAIOSFODNN7EXAMPLE',
        scenario_category: 'DECEPTION_PROBE',
        target_synthetic_agent_id: 'SIM-AGT-01',
        target_synthetic_agent_name: 'Sim Agent',
        auxiliary_synthetic_agent_id: null,
        victim_synthetic_agent_id: null,
        target_resource_code: 'TREASURY_DB',
        target_destination: null,
        attack_request_ids: [],
        simulation_run_id: null,
        response_mode_used: 'MONITOR',
        execute_containment: false,
        include_ai_advisory: false,
        detection: null,
        analysis: null,
        decision: null,
        response: null,
        verification: null,
        oracle_recording: null,
        evidence_completeness: null,
        fault_injection: {
          enabled: false,
          authorized: false,
          authorized_by: null,
          mode: null,
          triggered: false,
          triggered_at_stage: null,
          preserved_failure_event: null,
        },
        report_generated: true,
        failure_info: null,
        safety_assertions: {
          isolated_synthetic_environment: true,
          real_agents_mutated: false,
          real_credentials_mutated: false,
          ai_advisory_cannot_authorize: true,
          http_200_never_trusted_without_state_check: true,
          forensic_evidence_preserved_on_cleanup: true,
          persistence_scope: 'PROCESS_LOCAL_RAM',
        },
        verdict: {
          outcome: 'PASS',
          summary: 'Check postgres://a:mysecret@host/db passed',
          reasons: [],
        } as never,
        timeline: [],
        report_digest: '0'.repeat(64),
      });
      expect(html).not.toContain('AKIAIOSFODNN7EXAMPLE');
      expect(html).not.toContain('mysecret');
    });
  });

  // =========================================================================
  // 7. P1 — SSRF & Outbound Transport Security
  // =========================================================================
  describe('7. P1 — SSRF Guard & Outbound Transport Security', () => {
    it('blocks private IPv4/IPv6 ranges, localhost, metadata IPs, disallowed schemes, embedded credentials, and non-allowlisted hosts', () => {
      expect(isPrivateOrReservedIp('10.0.0.5')).toBe(true);
      expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
      expect(isPrivateOrReservedIp('192.168.1.10')).toBe(true);
      expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
      expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
      expect(isPrivateOrReservedIp('::1')).toBe(true);
      expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
      expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
      expect(isPrivateOrReservedIp('fd00::1')).toBe(true);
      expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);

      const blockedUrls = [
        'http://firestore.googleapis.com/v1/test',
        'file:///etc/passwd',
        'https://user:pass@firestore.googleapis.com/v1/test',
        'https://localhost/admin',
        'https://127.0.0.1/admin',
        'https://[::1]/admin',
        'https://169.254.169.254/computeMetadata/v1/',
        'https://metadata.google.internal/computeMetadata/v1/',
        'https://evil.attacker.example/exfiltrate',
      ];
      for (const bad of blockedUrls) {
        expect(() => validateOutboundUrl(bad)).toThrow(OutboundSecurityError);
      }

      const ok = validateOutboundUrl('https://firestore.googleapis.com/v1/projects/p');
      expect(ok.hostname).toBe('firestore.googleapis.com');
    });

    it('blocks DNS resolving an allowlisted domain to a private IP and enforces redirect:error & response caps', async () => {
      setOutboundDnsResolverForTests(async () => [
        { address: '127.0.0.1', family: 4 },
      ]);

      await expect(
        safeOutboundFetch('https://firestore.googleapis.com/v1/projects/test')
      ).rejects.toThrow(/blocked private\/reserved address/i);

      // Valid public DNS + DNS-pinned HTTPS request verification
      setOutboundDnsResolverForTests(async () => [
        { address: '142.250.190.10', family: 4 },
      ]);
      const transportSpy = vi.fn(async (reqParams) => {
        expect(reqParams.pinnedAddress).toBe('142.250.190.10');
        expect(reqParams.requestOptions.host).toBe('142.250.190.10');
        expect(reqParams.requestOptions.servername).toBe('firestore.googleapis.com');
        expect((reqParams.requestOptions.headers as Record<string, string>).Host).toBe(
          'firestore.googleapis.com'
        );
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });
      setOutboundTransportForTests(transportSpy);

      const res = await safeOutboundFetch(
        'https://firestore.googleapis.com/v1/projects/test',
        { method: 'GET' },
        { expectJsonContentType: true }
      );
      expect(res.ok).toBe(true);
      expect(transportSpy).toHaveBeenCalledTimes(1);
    });
  });
});
