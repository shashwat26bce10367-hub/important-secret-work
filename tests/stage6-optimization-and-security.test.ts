/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, beforeEach } from 'vitest';
import crypto from 'node:crypto';
import {
  QUALITY_CONFIGS,
  detectWebGLSupport,
  resolveInitialQualityLevel,
} from '../src/components/three/NexusCoreScene';
import { analyticsWorkerBridge } from '../src/workers/workerBridge';
import {
  executeAggregateEvents,
  executeCorrelationGraph,
  executeEvidenceIntegrity,
  executeRiskAnalysis,
} from '../src/workers/analyticsWorker';
import {
  backendComputationPool,
  type BulkHashChainItem,
} from '../server/services/workers/backendComputationPool';
import { safeCache } from '../server/services/caching/safeCacheService';
import { requestDeduplicator } from '../server/services/caching/requestDeduplicator';
import { redactSecrets } from '../server/security/secretsSanitizer';

describe('TRUSTFABRIC NEXUS — STAGE 6: PERFORMANCE, ACCELERATION & SECURITY HARDENING', () => {
  beforeEach(() => {
    safeCache.resetStatsForTests();
  });

  describe('Stage 6A & 6B — Frontend & Three.js GPU Optimization', () => {
    it('1. provides adaptive graphics quality configurations across all 5 tiers', () => {
      expect(QUALITY_CONFIGS['ULTRA']).toBeDefined();
      expect(QUALITY_CONFIGS['HIGH']).toBeDefined();
      expect(QUALITY_CONFIGS['BALANCED']).toBeDefined();
      expect(QUALITY_CONFIGS['PERFORMANCE']).toBeDefined();
      expect(QUALITY_CONFIGS['LOW-END']).toBeDefined();

      expect(QUALITY_CONFIGS['ULTRA'].particleCount).toBeGreaterThan(QUALITY_CONFIGS['HIGH'].particleCount);
      expect(QUALITY_CONFIGS['HIGH'].particleCount).toBeGreaterThan(QUALITY_CONFIGS['BALANCED'].particleCount);
      expect(QUALITY_CONFIGS['BALANCED'].particleCount).toBeGreaterThan(QUALITY_CONFIGS['PERFORMANCE'].particleCount);
      expect(QUALITY_CONFIGS['PERFORMANCE'].particleCount).toBeGreaterThan(QUALITY_CONFIGS['LOW-END'].particleCount);

      expect(QUALITY_CONFIGS['ULTRA'].maxPixelRatio).toBe(2.0);
      expect(QUALITY_CONFIGS['LOW-END'].maxPixelRatio).toBe(0.85);
    });

    it('2. detects software WebGL and resolves initial quality level conservatively', () => {
      const softLevel = resolveInitialQualityLevel(true);
      expect(softLevel).toBe('PERFORMANCE');

      const mockCanvasFactory = () => ({
        getContext: () => ({
          getExtension: () => ({ UNMASKED_RENDERER_WEBGL: 1 }),
          getParameter: () => 'llvmpipe (LLVM 12.0.0, 256 bits)',
        }),
      });

      const probe = detectWebGLSupport(mockCanvasFactory as unknown as () => HTMLCanvasElement);
      expect(probe.supported).toBe(true);
      expect(probe.isSoftwareGl).toBe(true);
    });
  });

  describe('Stage 6C — Web Worker Parallel Computation', () => {
    it('3. executes event aggregation off the main thread with accurate counts and time buckets', async () => {
      const sampleEvents = [
        { id: 'ev1', timestamp: '2026-11-24T10:15:00Z', severity: 'HIGH', agent_id: 'AGT-FIN-001', resource_id: 'FIN_DB' },
        { id: 'ev2', timestamp: '2026-11-24T10:20:00Z', severity: 'CRITICAL', agent_id: 'AGT-FIN-001', resource_id: 'FIN_DB' },
        { id: 'ev3', timestamp: '2026-11-24T11:05:00Z', severity: 'LOW', agent_id: 'AGT-HR-001', resource_id: 'HR_DB' },
      ];

      const result = await analyticsWorkerBridge.aggregateEvents({ events: sampleEvents });
      expect(result.totalCount).toBe(3);
      expect(result.bySeverity['HIGH']).toBe(1);
      expect(result.bySeverity['CRITICAL']).toBe(1);
      expect(result.bySeverity['LOW']).toBe(1);
      expect(result.byAgent['AGT-FIN-001']).toBe(2);
      expect(result.timeBuckets.length).toBeGreaterThanOrEqual(1);
    });

    it('4. computes correlation graph clusters and density scores without main-thread blocking', async () => {
      const payload = {
        nodes: [
          { id: 'n1', label: 'Agent 1', kind: 'agent' as const },
          { id: 'n2', label: 'DB 1', kind: 'resource' as const },
          { id: 'n3', label: 'Agent 2', kind: 'agent' as const },
          { id: 'n4', label: 'Isolated Resource', kind: 'resource' as const },
        ],
        links: [
          { source: 'n1', target: 'n2' },
          { source: 'n2', target: 'n3' },
        ],
      };

      const result = await analyticsWorkerBridge.analyzeCorrelationGraph(payload);
      expect(result.densityScore).toBeGreaterThan(0);
      expect(result.isolatedNodeIds).toContain('n4');
      expect(Object.keys(result.nodeClusters).length).toBeGreaterThanOrEqual(2);
    });

    it('5. calculates multi-factor risk scores and validates offline evidence chain integrity', async () => {
      const riskPayload = {
        actors: [
          { id: 'AGT-MAL-001', priorTrustScore: 30, violationCount: 3, confidentialAccessCount: 2 },
          { id: 'AGT-NORM-001', priorTrustScore: 98, violationCount: 0, confidentialAccessCount: 0 },
        ],
      };

      const riskResult = await analyticsWorkerBridge.calculateRiskScores(riskPayload);
      expect(riskResult.actorRiskScores['AGT-MAL-001'].riskTier).toBe('CRITICAL');
      expect(riskResult.actorRiskScores['AGT-NORM-001'].riskTier).toBe('LOW');

      // Evidence integrity verification with genuine SHA-256 digests and original payloads
      const genesis = '0'.repeat(64);
      const p0 = { record: 'record_0' };
      const h0 = crypto.createHash('sha256').update(JSON.stringify(p0)).digest('hex');
      const c0 = crypto.createHash('sha256').update(`0:R0:${genesis}:${h0}`).digest('hex');
      const p1 = { record: 'record_1' };
      const h1 = crypto.createHash('sha256').update(JSON.stringify(p1)).digest('hex');
      const c1 = crypto.createHash('sha256').update(`1:R1:${c0}:${h1}`).digest('hex');
      const p2 = { record: 'record_2' };
      const h2 = crypto.createHash('sha256').update(JSON.stringify(p2)).digest('hex');
      const c2 = crypto.createHash('sha256').update(`2:R2:${c1}:${h2}`).digest('hex');

      const chainPayload = {
        chain: [
          { index: 0, recordId: 'R0', payload: p0, payloadHash: h0, previousHash: genesis, currentHash: c0 },
          { index: 1, recordId: 'R1', payload: p1, payloadHash: h1, previousHash: c0, currentHash: c1 },
          { index: 2, recordId: 'R2', payload: p2, payloadHash: h2, previousHash: c1, currentHash: c2 },
        ],
      };

      const validResult = await analyticsWorkerBridge.checkEvidenceIntegrity(chainPayload);
      expect(validResult.verified).toBe(true);
      expect(validResult.recordsVerified).toBe(3);

      // Broken link test
      const brokenChain = {
        chain: [
          { index: 0, recordId: 'R0', payload: p0, payloadHash: h0, previousHash: genesis, currentHash: c0 },
          { index: 1, recordId: 'R1', payload: p1, payloadHash: h1, previousHash: 'f'.repeat(64), currentHash: c1 },
        ],
      };
      const brokenResult = await analyticsWorkerBridge.checkEvidenceIntegrity(brokenChain);
      expect(brokenResult.verified).toBe(false);
      expect(brokenResult.brokenLinkIndex).toBe(1);
    });

    it('6. verifies bulk evidence hash chains in backend worker pool with chunked event-loop yield', async () => {
      const chain: BulkHashChainItem[] = [];
      let prevHash = 'GENESIS_CHAIN_HEAD';

      for (let i = 0; i < 60; i++) {
        const recPayload = { idx: i, source: 'STAGE6_BULK_TEST' };
        const payloadSha = crypto.createHash('sha256').update(JSON.stringify(recPayload)).digest('hex');
        const currentHash = crypto
          .createHash('sha256')
          .update(`${i}:rec_${i}:${prevHash}:${payloadSha}`)
          .digest('hex');

        chain.push({
          index: i,
          record_id: `rec_${i}`,
          payload: recPayload,
          payload_sha256: payloadSha,
          previous_link_hash: prevHash,
          current_link_hash: currentHash,
        });
        prevHash = currentHash;
      }

      const verifyResult = await backendComputationPool.verifyBulkHashChain(chain);
      expect(verifyResult.valid).toBe(true);
      expect(verifyResult.total_links_verified).toBe(60);
      expect(verifyResult.invalid_link_index).toBeNull();

      // Tampered chain detection
      chain[35].previous_link_hash = 'TAMPERED_PREV_HASH';
      const tamperedResult = await backendComputationPool.verifyBulkHashChain(chain);
      expect(tamperedResult.valid).toBe(false);
      expect(tamperedResult.invalid_link_index).toBe(35);
    });

    it('7. computes Merkle roots and composite report digests for executive forensics', async () => {
      const digestPayload = {
        run_id: 'DEMO-RUN-6A',
        scenario_id: 'SCENARIO-C',
        event_ids: ['ev-1', 'ev-2', 'ev-3'],
        evidence_hashes: ['hash-a', 'hash-b', 'hash-c', 'hash-d'],
        actor_ids: ['AGT-FIN-001', 'AGT-SEC-002'],
      };

      const result = await backendComputationPool.computeReportDigests(digestPayload);
      expect(result.run_id).toBe('DEMO-RUN-6A');
      expect(result.composite_sha256).toHaveLength(64);
      expect(result.evidence_merkle_root).toHaveLength(64);
      expect(result.actors_hash).toHaveLength(64);
      expect(result.duration_ms).toBeGreaterThanOrEqual(0);
    });
  });

  describe('Stage 6D — Backend Performance, Safe Caching & Request Deduplication', () => {
    it('8. provides bounded LRU/TTL safe caching with hit/miss tracking and tag invalidation', () => {
      safeCache.set('test:key1', { count: 42 }, 10_000, ['agents', 'intelligence']);
      safeCache.set('test:key2', { active: true }, 10_000, ['resources']);

      // Cache hit
      const val1 = safeCache.get<{ count: number }>('test:key1');
      expect(val1?.count).toBe(42);

      // Cache miss
      const valMissing = safeCache.get('test:nonexistent');
      expect(valMissing).toBeNull();

      const statsBefore = safeCache.getStats();
      expect(statsBefore.hits).toBe(1);
      expect(statsBefore.misses).toBe(1);
      expect(statsBefore.hit_ratio_pct).toBe(50);

      // Invalidate by tag
      const invalidatedCount = safeCache.invalidateTag('agents');
      expect(invalidatedCount).toBe(1);

      // Verify key1 is purged but key2 remains
      expect(safeCache.get('test:key1')).toBeNull();
      expect(safeCache.get<{ active: boolean }>('test:key2')?.active).toBe(true);
    });

    it('9. deduplicates concurrent in-flight idempotent read requests', async () => {
      let factoryCalls = 0;
      const slowQuery = async () => {
        factoryCalls++;
        await new Promise((r) => setTimeout(r, 25));
        return { data: 'query_result' };
      };

      // 4 concurrent requests for the same key
      const [res1, res2, res3, res4] = await Promise.all([
        requestDeduplicator.execute('heavy_read_key', slowQuery),
        requestDeduplicator.execute('heavy_read_key', slowQuery),
        requestDeduplicator.execute('heavy_read_key', slowQuery),
        requestDeduplicator.execute('heavy_read_key', slowQuery),
      ]);

      expect(factoryCalls).toBe(1); // Exactly 1 underlying calculation executed
      expect(res1.data).toBe('query_result');
      expect(res2.data).toBe('query_result');
      expect(res3.data).toBe('query_result');
      expect(res4.data).toBe('query_result');
      expect(requestDeduplicator.getInFlightCount()).toBe(0);
    });
  });

  describe('Stage 6E — Advanced Security Hardening', () => {
    it('10. redacts secrets, Bearer tokens, and sensitive credential keys from data payloads', () => {
      const rawPayload = {
        name: 'Operation Diagnostic',
        api_token: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeak',
        password: 'SuperSecretPassword123!',
        details: {
          private_key: '-----BEGIN PRIVATE KEY-----...',
          safe_message: 'User completed operation',
        },
        raw_error: 'Connection failed with admin_key=lionheart1590 on host',
      };

      const sanitized = redactSecrets(rawPayload);
      expect(sanitized.api_token).toBe('[REDACTED_SECRET]');
      expect(sanitized.password).toBe('[REDACTED_SECRET]');
      expect(sanitized.details.private_key).toBe('[REDACTED_SECRET]');
      expect(sanitized.details.safe_message).toBe('User completed operation');
      expect(sanitized.raw_error).not.toContain('lionheart1590');
    });
  });
});
