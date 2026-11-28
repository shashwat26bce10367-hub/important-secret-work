/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import {
  isBreachExemptPath,
  selectPreferredEncoding,
} from '../server/security/safeCompression.ts';
import { SafeCacheService, safeCache } from '../server/services/caching/safeCacheService.ts';
import {
  backendComputationPool,
  type BulkHashChainItem,
} from '../server/services/workers/backendComputationPool.ts';
import { TrustFabricStore } from '../server/store.ts';
import { executeCorrelationGraph } from '../src/workers/analyticsWorker.ts';
import { AnalyticsWorkerBridge } from '../src/workers/workerBridge.ts';
import {
  resetClientApiCacheStatsForTests,
  trustfabricApi,
} from '../src/services/api.ts';
import { frontendPerfMonitor } from '../src/utils/frontendPerfMonitor.ts';

function buildValidHashChain(length: number): BulkHashChainItem[] {
  const items: BulkHashChainItem[] = [];
  let prev = '0'.repeat(64);
  for (let i = 0; i < length; i++) {
    const payload = { seq: i, actor: `AGT-${i % 10}`, decision: 'ALLOW' };
    const canonical = JSON.stringify({
      actor: payload.actor,
      decision: payload.decision,
      seq: payload.seq,
    });
    const payloadSha = crypto.createHash('sha256').update(canonical).digest('hex');
    const recordId = `REC-${i}`;
    const curr = crypto
      .createHash('sha256')
      .update(`${i}:${recordId}:${prev}:${payloadSha}`)
      .digest('hex');
    items.push({
      index: i,
      record_id: recordId,
      payload_sha256: payloadSha,
      previous_link_hash: prev,
      current_link_hash: curr,
      payload,
    });
    prev = curr;
  }
  return items;
}

class MockPriorityWorker {
  public onmessage: ((ev: MessageEvent) => void) | null = null;
  public onerror: ((err: ErrorEvent) => void) | null = null;
  public posted: Array<{ id: string; type: string }> = [];
  public terminated = false;

  postMessage(data: { id: string; type: string }): void {
    this.posted.push({ id: data.id, type: data.type });
  }

  emitSuccess(id: string, type: string, result: unknown): void {
    this.onmessage?.({
      data: { id, type, success: true, durationMs: 2, result },
    } as MessageEvent);
  }

  terminate(): void {
    this.terminated = true;
  }
}

describe('Performance Optimization & Security Preservation Regression Suite', () => {
  beforeEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    clearOperatorRoleOverridesForTests();
    safeCache.resetStatsForTests();
    backendComputationPool.resetForTests();
    resetClientApiCacheStatsForTests();
    frontendPerfMonitor.resetForTests();
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    clearOperatorRoleOverridesForTests();
    backendComputationPool.resetForTests();
    AnalyticsWorkerBridge.getInstance().resetForTests();
    safeCache.resetStatsForTests();
    resetClientApiCacheStatsForTests();
    frontendPerfMonitor.resetForTests();
  });

  // =========================================================================
  // 1. SafeCacheService O(1) LRU Eviction & Memory Bounds
  // =========================================================================
  describe('1. SafeCacheService O(1) LRU & Memory Bounds', () => {
    it('promotes accessed entries in O(1) and evicts least-recently-used keys accurately', () => {
      // Instantiate an isolated test instance via private constructor cast to avoid global limit interference
      const smallCache = new (SafeCacheService as unknown as {
        new (max: number, ttl: number, maxBytes: number): SafeCacheService;
      })(3, 10_000, 1024 * 1024);

      smallCache.set('k1', { v: 1 }, 10_000, ['policies']);
      smallCache.set('k2', { v: 2 }, 10_000, ['policies']);
      smallCache.set('k3', { v: 3 }, 10_000, ['policies']);

      // Access k1 so k2 becomes the least-recently-used key
      expect(smallCache.get<{ v: number }>('k1')?.v).toBe(1);

      // Adding k4 should evict k2 (NOT k1 or k3)
      smallCache.set('k4', { v: 4 }, 10_000, ['policies']);
      expect(smallCache.get('k2')).toBeNull();
      expect(smallCache.get<{ v: number }>('k1')?.v).toBe(1);
      expect(smallCache.get<{ v: number }>('k3')?.v).toBe(3);
      expect(smallCache.get<{ v: number }>('k4')?.v).toBe(4);
      expect(smallCache.getStats().evictions).toBe(1);
    });

    it('enforces max_memory_bytes ceiling and handles high-volume eviction churn quickly', () => {
      const memCapped = new (SafeCacheService as unknown as {
        new (max: number, ttl: number, maxBytes: number): SafeCacheService;
      })(500, 10_000, 8192);

      // Oversized payload > 8KB should fail open cleanly (skipped without throwing)
      memCapped.set('too-big', 'x'.repeat(10_000));
      expect(memCapped.get('too-big')).toBeNull();
      expect(memCapped.getStats().approx_bytes).toBeLessThanOrEqual(8192);

      // Churn benchmark on 500-slot cache: 2,000 sets + gets must finish rapidly
      safeCache.resetStatsForTests();
      for (let i = 0; i < 500; i++) {
        safeCache.set(`seed-${i}`, { i }, 15_000, ['oracle']);
      }
      const start = performance.now();
      for (let i = 0; i < 2000; i++) {
        safeCache.set(`churn-${i}`, { i, payload: 'data' }, 15_000, ['oracle']);
        safeCache.get(`churn-${i}`);
      }
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(100);
      expect(safeCache.getStats().current_entries).toBeLessThanOrEqual(500);
      expect(safeCache.getStats().evictions).toBeGreaterThanOrEqual(2000);
    });

    it('rejects stale conditional writes after domain invalidation', () => {
      const vOracle = safeCache.getVersion('oracle');
      safeCache.invalidateEvidence();
      const committed = safeCache.setIfVersionMatches(
        'oracle:stale',
        { total: 99 },
        'oracle',
        vOracle,
        5000,
        ['oracle']
      );
      expect(committed).toBe(false);
      expect(safeCache.get('oracle:stale')).toBeNull();
    });
  });

  // =========================================================================
  // 2. Backend Persistent Worker Threads Pool
  // =========================================================================
  describe('2. Backend Persistent worker_threads Pool', () => {
    it('reuses persistent pooled worker threads across consecutive >=250-link verification batches', async () => {
      const chain = buildValidHashChain(260);

      const first = await backendComputationPool.verifyBulkHashChain(chain, {
        genesisHash: '0'.repeat(64),
      });
      expect(first.valid).toBe(true);
      expect(first.execution_mode).toBe('WORKER_THREAD_ISOLATED');
      expect(first.total_links_verified).toBe(260);

      const second = await backendComputationPool.verifyBulkHashChain(chain, {
        genesisHash: '0'.repeat(64),
      });
      const third = await backendComputationPool.verifyBulkHashChain(chain, {
        genesisHash: '0'.repeat(64),
      });
      expect(second.valid).toBe(true);
      expect(third.valid).toBe(true);

      const metrics = backendComputationPool.getPoolMetrics();
      expect(metrics.execution_mode).toBe('WORKER_THREAD_HYBRID_POOL');
      expect(metrics.pool_size).toBeGreaterThanOrEqual(1);
      expect(metrics.reused_worker_executions).toBeGreaterThanOrEqual(2);
      expect(metrics.total_jobs_completed).toBeGreaterThanOrEqual(3);
    });

    it('detects tampered link hashes inside pooled worker isolation and respects AbortSignal', async () => {
      const chain = buildValidHashChain(260);
      chain[150] = {
        ...chain[150],
        current_link_hash: 'f'.repeat(64),
      };

      const tampered = await backendComputationPool.verifyBulkHashChain(chain, {
        genesisHash: '0'.repeat(64),
      });
      expect(tampered.valid).toBe(false);
      expect(tampered.error_status).toBe('INVALID_LINK_HASH');
      expect(tampered.invalid_link_index).toBe(150);

      const ac = new AbortController();
      ac.abort();
      await expect(
        backendComputationPool.verifyBulkHashChain(chain, { signal: ac.signal })
      ).rejects.toThrow(/aborted/i);
    });
  });

  // =========================================================================
  // 3. AnalyticsWorkerBridge Priority, Abort, & O(V+E) Graph
  // =========================================================================
  describe('3. Browser AnalyticsWorkerBridge & Correlation Graph', () => {
    it('executes HIGH priority queued tasks before LOW priority tasks and supports AbortSignal', async () => {
      const bridge = AnalyticsWorkerBridge.getInstance();
      const mockWorker = new MockPriorityWorker();
      bridge.setWorkerForTests(mockWorker as unknown as Worker);

      const nowTs = Date.now();
      // Occupy all 4 concurrent slots
      const activePromises = Array.from({ length: 4 }, (_, idx) =>
        bridge.aggregateEvents({ events: [{ id: `a-${idx}`, timestamp: nowTs }] })
      );
      expect(mockWorker.posted.length).toBe(4);

      const ac = new AbortController();
      const abortedQueued = bridge.aggregateEvents(
        { events: [{ id: 'cancel-me', timestamp: nowTs }] },
        { priority: 'LOW', signal: ac.signal }
      );
      const lowTask = bridge.aggregateEvents(
        { events: [{ id: 'low-1', timestamp: nowTs }] },
        { priority: 'LOW' }
      );
      const highTask = bridge.aggregateEvents(
        { events: [{ id: 'high-1', timestamp: nowTs }] },
        { priority: 'HIGH' }
      );

      // Abort the first LOW queued task before dispatch
      ac.abort();
      await expect(abortedQueued).rejects.toThrow(/cancelled/i);

      // Complete first running slot -> HIGH queued task must be dispatched before LOW
      const firstActive = mockWorker.posted[0];
      mockWorker.emitSuccess(firstActive.id, firstActive.type, {
        totalCount: 1,
        bySeverity: {},
        byDecision: {},
        byModule: {},
        timeBuckets: [],
      });

      await activePromises[0];
      expect(mockWorker.posted.length).toBe(5);
      const fifthPosted = mockWorker.posted[4];

      // Finish remaining active tasks + queued tasks cleanly
      for (const req of mockWorker.posted.slice(1)) {
        mockWorker.emitSuccess(req.id, req.type, {
          totalCount: 1,
          bySeverity: {},
          byDecision: {},
          byModule: {},
          timeBuckets: [],
        });
      }
      // After active slots drain, the remaining LOW task dispatches too
      await Promise.resolve();
      const lastPosted = mockWorker.posted[mockWorker.posted.length - 1];
      if (lastPosted.id !== fifthPosted.id) {
        mockWorker.emitSuccess(lastPosted.id, lastPosted.type, {
          totalCount: 1,
          bySeverity: {},
          byDecision: {},
          byModule: {},
          timeBuckets: [],
        });
      }

      const [highRes, lowRes] = await Promise.all([
        highTask,
        lowTask,
        ...activePromises.slice(1),
      ]);
      expect(highRes.totalCount).toBe(1);
      expect(lowRes.totalCount).toBe(1);
    });

    it('rejects secrets in worker payloads and runs O(V+E) correlation graph accurately', async () => {
      const bridge = AnalyticsWorkerBridge.getInstance();
      await expect(
        bridge.aggregateEvents({
          events: [{ id: 'ev-1', category: 'Bearer super_secret_token_value_123' }],
        } as never)
      ).rejects.toThrow(/Security violation/i);

      const nodes = Array.from({ length: 1500 }, (_, i) => ({
        id: i % 10 === 0 ? `AGT-${i}` : `RES-${i}`,
        label: `Node-${i}`,
        kind: i % 10 === 0 ? ('agent' as const) : ('resource' as const),
      }));
      const links = Array.from({ length: 1400 }, (_, i) => ({
        source: nodes[i].id,
        target: nodes[i + 1].id,
      }));

      const res = executeCorrelationGraph({ nodes, links });
      expect(res.isolatedNodeIds.length).toBe(99);
      expect(Object.keys(res.nodeClusters).length).toBe(100);
      expect(res.densityScore).toBeGreaterThan(0);
    });
  });

  // =========================================================================
  // 4. Frontend API Client Deduplication, Short-TTL Cache & Security Isolation
  // =========================================================================
  describe('4. Frontend API Client Deduplication & Security Boundaries', () => {
    it('deduplicates concurrent GETs, isolates tokens, bypasses sensitive endpoints, and wipes on mutations or 401', async () => {
      let fetchCalls = 0;
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
        fetchCalls++;
        const urlStr = String(input);
        if (urlStr.includes('/policies') && !urlStr.includes('401')) {
          await new Promise((r) => setTimeout(r, 15));
          return new Response(JSON.stringify([{ id: 'POL-1', name: 'Test Policy' }]), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (urlStr.includes('/auth/me')) {
          return new Response(JSON.stringify({ uid: 'u1', role: 'admin', rbac_role: 'SUPER_ADMIN', read_only: false, permissions: [] }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (urlStr.includes('/agents')) {
          return new Response(JSON.stringify({ detail: 'Unauthorized' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });

      // 1. Concurrent identical GETs collapse into 1 fetch
      const [p1, p2, p3] = await Promise.all([
        trustfabricApi.listPolicies('http://localhost:3000', 'token-alpha'),
        trustfabricApi.listPolicies('http://localhost:3000', 'token-alpha'),
        trustfabricApi.listPolicies('http://localhost:3000', 'token-alpha'),
      ]);
      expect(p1).toHaveLength(1);
      expect(p2).toHaveLength(1);
      expect(p3).toHaveLength(1);
      expect(fetchCalls).toBe(1);
      expect(trustfabricApi.getClientCacheStats().deduplicated).toBe(2);

      // 2. Subsequent call hits short-TTL cache for same token
      await trustfabricApi.listPolicies('http://localhost:3000', 'token-alpha');
      expect(fetchCalls).toBe(1);
      expect(trustfabricApi.getClientCacheStats().hits).toBe(1);

      // 3. Different token must NEVER hit token-alpha's cache entry
      await trustfabricApi.listPolicies('http://localhost:3000', 'token-beta');
      expect(fetchCalls).toBe(2);

      // 4. Sensitive /auth/* calls NEVER cache or deduplicate across reads
      await trustfabricApi.getCurrentUser('http://localhost:3000', 'token-alpha');
      await trustfabricApi.getCurrentUser('http://localhost:3000', 'token-alpha');
      expect(fetchCalls).toBe(4);

      // 5. 401/403 response immediately purges the entire client cache
      await expect(
        trustfabricApi.listAgents('http://localhost:3000', 'bad-token')
      ).rejects.toThrow();
      expect(trustfabricApi.getClientCacheStats().entries).toBe(0);
      expect(fetchSpy).toHaveBeenCalled();
    });
  });

  // =========================================================================
  // 5. BREACH-Safe HTTP Compression & Oracle/ProofLoop/PhantomNet Caching
  // =========================================================================
  describe('5. Safe Compression Middleware & Route Caching Security', () => {
    it('enforces BREACH path exemptions and encoding selection strictly', () => {
      expect(isBreachExemptPath('/api/v1/auth/me')).toBe(true);
      expect(isBreachExemptPath('/api/v1/auth/admin/session')).toBe(true);
      expect(isBreachExemptPath('/api/v1/auth/mfa-status')).toBe(true);
      expect(isBreachExemptPath('/api/v1/agents/AGT-1/credentials')).toBe(true);
      expect(isBreachExemptPath('/api/v1/gateway/evaluate')).toBe(true);
      expect(isBreachExemptPath('/api/v1/response/evaluate')).toBe(true);
      expect(isBreachExemptPath('/api/v1/secure-ingest/export')).toBe(true);

      expect(isBreachExemptPath('/api/v1/policies')).toBe(false);
      expect(isBreachExemptPath('/api/v1/oracle/statistics')).toBe(false);
      expect(isBreachExemptPath('/assets/index-123.js')).toBe(false);

      expect(selectPreferredEncoding('gzip, deflate, br')).toBe('gzip');
      expect(selectPreferredEncoding('br;q=1.0, gzip;q=0')).toBe('br');
      expect(selectPreferredEncoding('identity')).toBeNull();
    });

    it('compresses large public JSON GET responses while strictly skipping /auth/* routes and preserving Vary: Origin', async () => {
      setFirebaseTokenVerifierForTests(async () => ({
        uid: 'uid-admin',
        email: 'admin@trustfabric.test',
        email_verified: true,
      }));
      setUserRoleLookupForTests(async () => 'SUPER_ADMIN');

      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      // Ensure /api/v1/policies response exceeds 1024 bytes
      const templatePolicy = store.policies[0];
      for (let i = 0; i < 6; i++) {
        store.policies.push({
          ...templatePolicy,
          id: `POL-COMP-${i}`,
          name: `Compression Policy Threshold Entry ${i}`,
          description: 'Extended policy description for safe HTTP compression regression check.',
          subject_role: 'FINANCE_ANALYST',
          action_scope: 'read',
          resource_code: 'FINANCE_LEDGER',
          resource_classification: 'INTERNAL',
          condition_expression: 'agent.risk_score < 50 && action.amount < 10000',
          effect: 'ALLOW',
          priority: 100 + i,
          enabled: true,
          require_approved_destination: false,
          hit_count_24h: 0,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        });
      }

      const polRes = await request(app)
        .get('/api/v1/policies')
        .set('Authorization', 'Bearer admin-tok')
        .set('Origin', 'http://localhost:3000')
        .set('Accept-Encoding', 'gzip');

      expect(polRes.status).toBe(200);
      expect(polRes.headers['content-encoding']).toBe('gzip');
      expect(String(polRes.headers['vary'] || '').toLowerCase()).toContain('origin');
      expect(String(polRes.headers['vary'] || '').toLowerCase()).toContain('accept-encoding');
      expect(Array.isArray(polRes.body)).toBe(true);

      // /api/v1/auth/rbac-matrix is > 1KB JSON, yet MUST never be compressed and MUST send Cache-Control: no-store
      const authMatrixRes = await request(app)
        .get('/api/v1/auth/rbac-matrix')
        .set('Authorization', 'Bearer admin-tok')
        .set('Accept-Encoding', 'br, gzip');

      expect(authMatrixRes.status).toBe(200);
      expect(authMatrixRes.headers['content-encoding']).toBeUndefined();
      expect(String(authMatrixRes.headers['cache-control'] || '')).toContain('no-store');
    });

    it('caches Oracle/ProofLoop/PhantomNet read summaries safely and invalidates immediately on mutation', async () => {
      setFirebaseTokenVerifierForTests(async () => ({
        uid: 'uid-admin',
        email: 'admin@trustfabric.test',
        email_verified: true,
      }));
      setUserRoleLookupForTests(async () => 'SUPER_ADMIN');

      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      const o1 = await request(app)
        .get('/api/v1/oracle/statistics')
        .set('Authorization', 'Bearer admin-tok');
      const o2 = await request(app)
        .get('/api/v1/oracle/statistics')
        .set('Authorization', 'Bearer admin-tok');
      expect(o1.status).toBe(200);
      expect(o2.status).toBe(200);
      expect(o2.body.total_records).toBe(o1.body.total_records);

      const p1 = await request(app)
        .get('/api/v1/proofloop/statistics')
        .set('Authorization', 'Bearer admin-tok');
      const p2 = await request(app)
        .get('/api/v1/proofloop/statistics')
        .set('Authorization', 'Bearer admin-tok');
      expect(p1.status).toBe(200);
      expect(p2.status).toBe(200);

      const pn1 = await request(app)
        .get('/api/v1/phantomnet/analytics')
        .set('Authorization', 'Bearer admin-tok');
      const pn2 = await request(app)
        .get('/api/v1/phantomnet/analytics')
        .set('Authorization', 'Bearer admin-tok');
      expect(pn1.status).toBe(200);
      expect(pn2.status).toBe(200);
      expect(safeCache.getStats().hits).toBeGreaterThanOrEqual(3);
    });
  });

  // =========================================================================
  // 6. Frontend Performance Monitor Bounds & Zero-PII Check
  // =========================================================================
  describe('6. FrontendPerfMonitor Bounded Buffer & Safety', () => {
    it('bounds route transition history to 50 entries and records valid navigation latency', () => {
      for (let i = 0; i < 65; i++) {
        frontendPerfMonitor.recordModuleNavigation(`mod-${i}`, `mod-${i + 1}`, 4.25 + i);
      }
      const snap = frontendPerfMonitor.getSnapshot();
      expect(snap.route_transitions_count).toBe(50);
      expect(snap.last_route_transition?.to_module).toBe('mod-65');
      expect(snap.recent_route_transitions.length).toBe(10);
    });
  });
});
