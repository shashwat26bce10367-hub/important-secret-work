/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import os from 'node:os';
import {
  monitorEventLoopDelay,
  performance,
  type EventLoopUtilization,
  type IntervalHistogram,
} from 'node:perf_hooks';
import { Worker } from 'node:worker_threads';

const HEX64_REGEX = /^[a-f0-9]{64}$/i;
const DEFAULT_ZERO_GENESIS = '0'.repeat(64);
const LEGACY_GENESIS = 'GENESIS_CHAIN_HEAD';

function sortJsonKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJsonKeys);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) out[k] = sortJsonKeys(v);
    }
    return out;
  }
  return value;
}

export interface BulkHashChainItem {
  index: number;
  record_id: string;
  payload_sha256: string;
  previous_link_hash: string;
  current_link_hash: string;
  payload?: Record<string, unknown>;
}

export interface BulkHashVerificationResult {
  valid: boolean;
  total_links_verified: number;
  invalid_link_index: number | null;
  error_status?: string;
  details?: string;
  missing_payload_indices?: number[];
  verification_scope?:
    | 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN'
    | 'INCOMPLETE_MISSING_PAYLOAD'
    | 'FAILED';
  checks_passed?: string[];
  checks_incomplete?: string[];
  execution_mode: 'EVENT_LOOP_CHUNKED_POOL' | 'WORKER_THREAD_ISOLATED';
  duration_ms: number;
}

export interface ReportDigestComputationPayload {
  run_id: string;
  scenario_id: string;
  event_ids: string[];
  evidence_hashes: string[];
  actor_ids: string[];
}

export interface ReportDigestComputationResult {
  run_id: string;
  composite_sha256: string;
  evidence_merkle_root: string;
  actors_hash: string;
  duration_ms: number;
}

export interface ForensicNode {
  id: string;
  type: 'AGENT' | 'RESOURCE' | 'DECOY' | 'POLICY' | 'INCIDENT';
  label: string;
}

export interface ForensicEdge {
  source: string;
  target: string;
  action: string;
  severity: string;
}

export interface ForensicClusterResult {
  clusters: Array<{ cluster_id: string; member_ids: string[]; primary_actor_id?: string }>;
  isolated_nodes: string[];
  total_edges: number;
  density: number;
  duration_ms: number;
}

export interface PoolMetrics {
  execution_mode: 'EVENT_LOOP_CHUNKED_POOL' | 'WORKER_THREAD_HYBRID_POOL';
  worker_threads_supported: boolean;
  active_jobs: number;
  queued_jobs: number;
  max_concurrency: number;
  max_queue_size: number;
  pool_size: number;
  busy_workers: number;
  reused_worker_executions: number;
  worker_restarts: number;
  avg_queue_wait_ms: number;
  total_jobs_completed: number;
  total_jobs_rejected: number;
  total_jobs_timed_out: number;
  total_jobs_failed: number;
  last_measured_event_loop_delay_ms: number;
  event_loop_utilization: number;
  memory_usage_mb: { rss: number; heapUsed: number };
  is_shutting_down: boolean;
}

interface QueuedJob {
  id: string;
  enqueuedAt: number;
  run: () => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

interface PooledWorkerEntry {
  id: number;
  worker: Worker;
  busy: boolean;
  jobsProcessed: number;
  lastUsedAt: number;
  activeJobId: string | null;
}

interface PendingWorkerJob {
  workerId: number;
  timer: NodeJS.Timeout;
  resolve: (val: unknown) => void;
  reject: (err: Error) => void;
  cleanupAbort: () => void;
}

/**
 * Persistent long-lived Worker thread script executing queued compute tasks
 * via message passing so threads are reused across requests instead of
 * paying V8 isolate cold-start cost on every job.
 */
const PERSISTENT_WORKER_SCRIPT = `
const { parentPort } = require('node:worker_threads');
const crypto = require('node:crypto');
const HEX64 = /^[a-f0-9]{64}$/i;
const DEFAULT_ZERO_GENESIS = '0'.repeat(64);
const LEGACY_GENESIS = 'GENESIS_CHAIN_HEAD';

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v !== null && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== undefined) out[k] = sortKeys(v[k]);
    }
    return out;
  }
  return v;
}

function verifyChain(chain, genesisHash) {
  if (!Array.isArray(chain) || chain.length === 0) {
    return {
      valid: false,
      invalid_link_index: null,
      total_links_verified: 0,
      error_status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
      missing_payload_indices: [],
      verification_scope: 'INCOMPLETE_MISSING_PAYLOAD',
      checks_passed: [],
      checks_incomplete: ['CHAIN_POPULATED', 'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
      details: 'Empty evidence chain: no payloads available for verification.',
    };
  }
  let prevHash = genesisHash || LEGACY_GENESIS;
  const seenIds = new Set();
  const missingPayloadIndices = [];
  for (let i = 0; i < chain.length; i++) {
    const link = chain[i];
    if (!link || typeof link !== 'object') {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'VERIFICATION_ERROR', verification_scope: 'FAILED', details: 'Malformed chain item.' };
    }
    if (seenIds.has(link.record_id)) {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'DUPLICATE_RECORD', verification_scope: 'FAILED', details: "Duplicate record_id '" + link.record_id + "' at index " + i + "." };
    }
    seenIds.add(link.record_id);

    if (link.index !== i) {
      const existsLater = chain.slice(i + 1).some((r) => r && r.index === i);
      return {
        valid: false,
        invalid_link_index: i,
        total_links_verified: i,
        error_status: existsLater ? 'INVALID_SEQUENCE' : 'MISSING_RECORD',
        verification_scope: 'FAILED',
        details: existsLater ? 'Out-of-order sequence index ' + link.index : 'Missing sequence index ' + i,
      };
    }
    if (!HEX64.test(link.payload_sha256)) {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'INVALID_PAYLOAD_HASH', verification_scope: 'FAILED', details: 'Invalid payload_sha256 format at index ' + i };
    }
    if (!HEX64.test(link.current_link_hash)) {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'INVALID_LINK_HASH', verification_scope: 'FAILED', details: 'Invalid current_link_hash format at index ' + i };
    }
    if (i === 0) {
      const validGenesis = genesisHash
        ? link.previous_link_hash === genesisHash
        : (link.previous_link_hash === DEFAULT_ZERO_GENESIS || link.previous_link_hash === LEGACY_GENESIS);
      if (!validGenesis) {
        return { valid: false, invalid_link_index: 0, total_links_verified: 0, error_status: 'INVALID_GENESIS', verification_scope: 'FAILED', details: 'Genesis previous_link_hash mismatch at index 0.' };
      }
    } else if (link.previous_link_hash !== prevHash) {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'BROKEN_CHAIN', verification_scope: 'FAILED', details: 'Broken link at index ' + i };
    }
    if (link.payload !== undefined && link.payload !== null && typeof link.payload === 'object') {
      const computedPayloadSha = crypto.createHash('sha256').update(JSON.stringify(sortKeys(link.payload))).digest('hex');
      if (computedPayloadSha.toLowerCase() !== link.payload_sha256.toLowerCase()) {
        return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'INVALID_PAYLOAD_HASH', verification_scope: 'FAILED', details: 'Canonical payload digest mismatch at index ' + i };
      }
    } else {
      missingPayloadIndices.push(i);
    }
    const expected = crypto.createHash('sha256').update(link.index + ':' + link.record_id + ':' + link.previous_link_hash + ':' + link.payload_sha256).digest('hex');
    if (link.current_link_hash.toLowerCase() !== expected.toLowerCase()) {
      return { valid: false, invalid_link_index: i, total_links_verified: i, error_status: 'INVALID_LINK_HASH', verification_scope: 'FAILED', details: 'Link hash mismatch at index ' + i };
    }
    prevHash = link.current_link_hash;
  }
  const checksPassed = ['SEQUENCE_CONTINUITY', 'DUPLICATE_CHECK', 'GENESIS_CHECK', 'PREDECESSOR_HASH_LINKAGE', 'LINK_DIGEST_RECOMPUTATION'];
  if (missingPayloadIndices.length > 0) {
    return {
      valid: false,
      invalid_link_index: missingPayloadIndices[0],
      total_links_verified: chain.length - missingPayloadIndices.length,
      error_status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
      missing_payload_indices: missingPayloadIndices,
      verification_scope: 'INCOMPLETE_MISSING_PAYLOAD',
      checks_passed: checksPassed,
      checks_incomplete: ['CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
      details: 'Original canonical payload unavailable for ' + missingPayloadIndices.length + ' record(s); canonical payload SHA-256 recomputation could not be completed.',
    };
  }
  return {
    valid: true,
    invalid_link_index: null,
    total_links_verified: chain.length,
    missing_payload_indices: [],
    verification_scope: 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN',
    checks_passed: [...checksPassed, 'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
    checks_incomplete: [],
  };
}

function computeDigests(payload) {
  const sortedActors = [...(payload.actor_ids || [])].sort();
  const actorsHash = crypto.createHash('sha256').update(sortedActors.join(',')).digest('hex');
  let currentLevel = payload.evidence_hashes && payload.evidence_hashes.length > 0
    ? [...payload.evidence_hashes]
    : [crypto.createHash('sha256').update('EMPTY_EVIDENCE').digest('hex')];
  while (currentLevel.length > 1) {
    const nextLevel = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i];
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : left;
      nextLevel.push(crypto.createHash('sha256').update(left + ':' + right).digest('hex'));
    }
    currentLevel = nextLevel;
  }
  const evidenceMerkleRoot = currentLevel[0];
  const compositeSha256 = crypto.createHash('sha256')
    .update(payload.run_id + ':' + payload.scenario_id + ':' + actorsHash + ':' + evidenceMerkleRoot + ':' + ((payload.event_ids || []).length))
    .digest('hex');
  return {
    run_id: payload.run_id,
    composite_sha256: compositeSha256,
    evidence_merkle_root: evidenceMerkleRoot,
    actors_hash: actorsHash,
  };
}

function computeClusters(nodes, edges) {
  const adjacency = new Map();
  for (const n of nodes) adjacency.set(n.id, new Set());
  for (const e of edges) {
    if (!adjacency.has(e.source)) adjacency.set(e.source, new Set());
    if (!adjacency.has(e.target)) adjacency.set(e.target, new Set());
    adjacency.get(e.source).add(e.target);
    adjacency.get(e.target).add(e.source);
  }
  const visited = new Set();
  const clusters = [];
  let cIdx = 1;
  for (const n of nodes) {
    if (visited.has(n.id)) continue;
    const members = [];
    const queue = [n.id];
    let head = 0;
    visited.add(n.id);
    while (head < queue.length) {
      const curr = queue[head++];
      members.push(curr);
      const neighbors = adjacency.get(curr) || new Set();
      for (const neighbor of neighbors) {
        if (!visited.has(neighbor)) {
          visited.add(neighbor);
          queue.push(neighbor);
        }
      }
    }
    const primaryActor = members.find((id) => id.startsWith('AGT-') || id.startsWith('SIM-AGT-'));
    clusters.push({ cluster_id: 'CLUSTER_' + (cIdx++), member_ids: members, primary_actor_id: primaryActor });
  }
  const isolatedNodes = nodes.filter((n) => (adjacency.get(n.id)?.size || 0) === 0).map((n) => n.id);
  const maxEdges = nodes.length > 1 ? (nodes.length * (nodes.length - 1)) / 2 : 1;
  const density = Math.min(1, Number((edges.length / maxEdges).toFixed(3)));
  return { clusters, isolated_nodes: isolatedNodes, total_edges: edges.length, density };
}

parentPort.on('message', (msg) => {
  if (!msg || !msg.jobId) return;
  try {
    let result;
    if (msg.type === 'VERIFY_CHAIN') {
      result = verifyChain(msg.payload.chain, msg.payload.genesisHash);
    } else if (msg.type === 'COMPUTE_DIGESTS') {
      result = computeDigests(msg.payload);
    } else if (msg.type === 'FORENSIC_CLUSTERS') {
      result = computeClusters(msg.payload.nodes, msg.payload.edges);
    } else {
      throw new Error('Unsupported worker job type: ' + String(msg.type));
    }
    parentPort.postMessage({ jobId: msg.jobId, ok: true, result });
  } catch (e) {
    parentPort.postMessage({
      jobId: msg.jobId,
      ok: false,
      error: e && e.message ? e.message : 'Worker thread execution error',
    });
  }
});
`;

export class BackendComputationPool {
  private static instance: BackendComputationPool | null = null;
  private maxConcurrency: number;
  private maxQueueSize = 32;
  private activeJobs = 0;
  private jobQueue: QueuedJob[] = [];
  private poolWorkers: PooledWorkerEntry[] = [];
  private pendingWorkerJobs = new Map<string, PendingWorkerJob>();
  private nextWorkerId = 1;
  private isShuttingDown = false;

  private totalCompleted = 0;
  private totalRejected = 0;
  private totalTimedOut = 0;
  private totalFailed = 0;
  private reusedWorkerExecutions = 0;
  private workerRestarts = 0;
  private queueWaitSampleCount = 0;
  private totalQueueWaitMs = 0;

  private lastLoopDelayMs = 0;
  private lastElu: EventLoopUtilization;
  private lastUtilization = 0;
  private delayHistogram: IntervalHistogram | null = null;
  private loopProbeTimer: NodeJS.Timeout | null = null;
  private idleWorkerSweepTimer: NodeJS.Timeout | null = null;

  private constructor() {
    this.maxConcurrency = Math.min(4, Math.max(1, os.cpus().length));
    this.lastElu = performance.eventLoopUtilization();
    this.startEventLoopMonitor();
  }

  public static getInstance(): BackendComputationPool {
    if (!BackendComputationPool.instance) {
      BackendComputationPool.instance = new BackendComputationPool();
    }
    return BackendComputationPool.instance;
  }

  private startEventLoopMonitor(): void {
    try {
      this.delayHistogram = monitorEventLoopDelay({ resolution: 20 });
      this.delayHistogram.enable();
    } catch {
      this.delayHistogram = null;
    }

    const probe = () => {
      if (this.isShuttingDown) return;
      const start = performance.now();
      setImmediate(() => {
        const measuredImmediateMs = performance.now() - start;
        const p95DelayMs = this.delayHistogram
          ? this.delayHistogram.percentile(95) / 1e6
          : 0;
        this.lastLoopDelayMs = Number(
          Math.max(measuredImmediateMs, Number.isFinite(p95DelayMs) ? p95DelayMs : 0).toFixed(2)
        );
        const currElu = performance.eventLoopUtilization();
        const diffElu = performance.eventLoopUtilization(currElu, this.lastElu);
        this.lastElu = currElu;
        this.lastUtilization = Number(diffElu.utilization.toFixed(4));
        if (!this.isShuttingDown) {
          this.loopProbeTimer = setTimeout(probe, 2000);
          this.loopProbeTimer.unref();
        }
      });
    };
    probe();
  }

  private scheduleIdleWorkerSweep(): void {
    if (this.idleWorkerSweepTimer || this.isShuttingDown) return;
    this.idleWorkerSweepTimer = setTimeout(() => {
      this.idleWorkerSweepTimer = null;
      if (this.isShuttingDown) return;
      const now = Date.now();
      const kept: PooledWorkerEntry[] = [];
      for (const entry of this.poolWorkers) {
        if (!entry.busy && kept.length >= 1 && now - entry.lastUsedAt > 45_000) {
          void entry.worker.terminate().catch(() => 0);
        } else {
          kept.push(entry);
        }
      }
      this.poolWorkers = kept;
      if (this.poolWorkers.length > 1) {
        this.scheduleIdleWorkerSweep();
      }
    }, 30_000);
    this.idleWorkerSweepTimer.unref();
  }

  private createPooledWorker(): PooledWorkerEntry {
    const workerId = this.nextWorkerId++;
    const worker = new Worker(PERSISTENT_WORKER_SCRIPT, {
      eval: true,
      resourceLimits: { maxOldGenerationSizeMb: 128 },
    });

    const entry: PooledWorkerEntry = {
      id: workerId,
      worker,
      busy: false,
      jobsProcessed: 0,
      lastUsedAt: Date.now(),
      activeJobId: null,
    };

    worker.on(
      'message',
      (msg: { jobId?: string; ok?: boolean; result?: unknown; error?: string }) => {
        const jobId = msg?.jobId;
        if (!jobId) return;
        const pending = this.pendingWorkerJobs.get(jobId);
        entry.busy = false;
        entry.activeJobId = null;
        entry.lastUsedAt = Date.now();
        worker.unref();
        if (!pending) return;

        this.pendingWorkerJobs.delete(jobId);
        clearTimeout(pending.timer);
        pending.cleanupAbort();

        if (msg.ok) {
          pending.resolve(msg.result);
        } else {
          this.totalFailed++;
          pending.reject(new Error(msg.error || 'Worker thread job execution failed.'));
        }
      }
    );

    const handleWorkerDeath = (reason: string) => {
      this.poolWorkers = this.poolWorkers.filter((w) => w.id !== workerId);
      if (!this.isShuttingDown) {
        this.workerRestarts++;
      }
      const pendingId = entry.activeJobId;
      entry.busy = false;
      entry.activeJobId = null;
      if (pendingId) {
        const pending = this.pendingWorkerJobs.get(pendingId);
        if (pending) {
          this.pendingWorkerJobs.delete(pendingId);
          clearTimeout(pending.timer);
          pending.cleanupAbort();
          this.totalFailed++;
          pending.reject(new Error(reason));
        }
      }
    };

    worker.on('error', (err) => {
      handleWorkerDeath(err instanceof Error ? err.message : 'Worker thread execution error.');
    });

    worker.on('exit', (code) => {
      if (this.poolWorkers.some((w) => w.id === workerId)) {
        handleWorkerDeath(
          code === 0
            ? 'Worker thread exited while processing job.'
            : `Worker thread exited unexpectedly with code ${code}.`
        );
      }
    });

    this.poolWorkers.push(entry);
    this.scheduleIdleWorkerSweep();
    return entry;
  }

  private getOrSpawnWorker(): PooledWorkerEntry {
    const idle = this.poolWorkers.find((w) => !w.busy);
    if (idle) return idle;
    if (this.poolWorkers.length < this.maxConcurrency) {
      return this.createPooledWorker();
    }
    // Fallback should not happen because acquireSlot() enforces <= maxConcurrency
    return this.createPooledWorker();
  }

  private runInWorkerPool<T>(
    type: 'VERIFY_CHAIN' | 'COMPUTE_DIGESTS' | 'FORENSIC_CLUSTERS',
    payload: unknown,
    timeoutMs: number,
    signal?: AbortSignal
  ): Promise<T> {
    if (signal?.aborted) {
      return Promise.reject(new Error('Computation aborted by caller.'));
    }

    const entry = this.getOrSpawnWorker();
    entry.busy = true;
    entry.jobsProcessed += 1;
    if (entry.jobsProcessed > 1) {
      this.reusedWorkerExecutions += 1;
    }
    entry.lastUsedAt = Date.now();
    entry.worker.ref();

    const jobId = `wp_${entry.id}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    entry.activeJobId = jobId;

    return new Promise<T>((resolve, reject) => {
      const cleanupAbort = () => {
        if (signal && onAbort) {
          signal.removeEventListener('abort', onAbort);
        }
      };

      const terminateHungWorker = (err: Error, isTimeout: boolean) => {
        const pending = this.pendingWorkerJobs.get(jobId);
        if (!pending) return;
        this.pendingWorkerJobs.delete(jobId);
        clearTimeout(pending.timer);
        cleanupAbort();
        entry.busy = false;
        entry.activeJobId = null;
        this.poolWorkers = this.poolWorkers.filter((w) => w.id !== entry.id);
        if (isTimeout) {
          this.totalTimedOut++;
        }
        void entry.worker.terminate().catch(() => 0);
        reject(err);
      };

      const onAbort = () => {
        terminateHungWorker(new Error('Computation aborted by caller.'), false);
      };

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      const timer = setTimeout(() => {
        terminateHungWorker(
          new Error(`Worker thread verification timed out after ${timeoutMs}ms.`),
          true
        );
      }, timeoutMs);

      this.pendingWorkerJobs.set(jobId, {
        workerId: entry.id,
        timer,
        resolve: resolve as (val: unknown) => void,
        reject,
        cleanupAbort,
      });

      entry.worker.postMessage({ jobId, type, payload });
    });
  }

  private async acquireSlot(jobTimeoutMs = 10000): Promise<{
    release: () => void;
    deadlineAt: number;
  }> {
    if (this.isShuttingDown) {
      this.totalRejected++;
      throw new Error('Computation pool is shutting down.');
    }

    const effectiveTimeout = Math.max(10, jobTimeoutMs);

    if (this.activeJobs < this.maxConcurrency) {
      this.activeJobs++;
      this.queueWaitSampleCount++;
      let released = false;
      return {
        deadlineAt: performance.now() + effectiveTimeout,
        release: () => {
          if (!released) {
            released = true;
            this.releaseSlot();
          }
        },
      };
    }

    if (this.jobQueue.length >= this.maxQueueSize) {
      this.totalRejected++;
      throw new Error(
        `Computation pool queue full: backpressure applied (max ${this.maxQueueSize} queued jobs).`
      );
    }

    const jobId = `cjob_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const enqueuedAt = performance.now();

    return new Promise<{ release: () => void; deadlineAt: number }>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.jobQueue.findIndex((j) => j.id === jobId);
        if (idx !== -1) {
          this.jobQueue.splice(idx, 1);
          this.totalTimedOut++;
          reject(new Error(`Computation pool job ${jobId} timed out in queue after ${effectiveTimeout}ms.`));
        }
      }, effectiveTimeout);

      this.jobQueue.push({
        id: jobId,
        enqueuedAt,
        timer,
        reject,
        run: () => {
          clearTimeout(timer);
          this.totalQueueWaitMs += Math.max(0, performance.now() - enqueuedAt);
          this.queueWaitSampleCount++;
          this.activeJobs++;
          let released = false;
          resolve({
            deadlineAt: performance.now() + effectiveTimeout,
            release: () => {
              if (!released) {
                released = true;
                this.releaseSlot();
              }
            },
          });
        },
      });
    });
  }

  private releaseSlot(): void {
    this.activeJobs = Math.max(0, this.activeJobs - 1);
    this.totalCompleted++;

    if (this.jobQueue.length > 0 && this.activeJobs < this.maxConcurrency && !this.isShuttingDown) {
      const nextJob = this.jobQueue.shift();
      if (nextJob) {
        nextJob.run();
      }
    }
  }

  /**
   * Bulk verifies an SHA-256 evidence chain either in bounded persistent node:worker_threads isolation
   * or in non-blocking chunked batches with periodic event-loop yield.
   */
  public async verifyBulkHashChain(
    chain: BulkHashChainItem[],
    options?: {
      timeoutMs?: number;
      signal?: AbortSignal;
      genesisHash?: string;
      isolateInWorkerThread?: boolean;
    }
  ): Promise<BulkHashVerificationResult> {
    if (!Array.isArray(chain)) {
      throw new Error('Chain must be an array of evidence items.');
    }
    if (chain.length > 5000) {
      throw new Error('Chain item count exceeds maximum computation limit (5000 items).');
    }

    const timeoutMs = options?.timeoutMs ?? 10000;
    const { release, deadlineAt } = await this.acquireSlot(timeoutMs);
    const startMs = performance.now();

    try {
      if (options?.isolateInWorkerThread || chain.length >= 250) {
        const remainingMs = Math.max(25, Math.floor(deadlineAt - performance.now()));
        const workerRes = await this.runInWorkerPool<
          Omit<BulkHashVerificationResult, 'duration_ms' | 'execution_mode'>
        >(
          'VERIFY_CHAIN',
          { chain, genesisHash: options?.genesisHash },
          remainingMs,
          options?.signal
        );
        return {
          ...workerRes,
          execution_mode: 'WORKER_THREAD_ISOLATED',
          duration_ms: Number((performance.now() - startMs).toFixed(2)),
        };
      }

      if (chain.length === 0) {
        return {
          valid: false,
          total_links_verified: 0,
          invalid_link_index: null,
          error_status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
          details: 'Empty evidence chain: no payloads available for verification.',
          missing_payload_indices: [],
          verification_scope: 'INCOMPLETE_MISSING_PAYLOAD',
          checks_passed: [],
          checks_incomplete: ['CHAIN_POPULATED', 'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
          execution_mode: 'EVENT_LOOP_CHUNKED_POOL',
          duration_ms: Number((performance.now() - startMs).toFixed(2)),
        };
      }

      let valid = true;
      let invalidLinkIndex: number | null = null;
      let errorStatus: string | undefined;
      let details: string | undefined;
      let prevHash = options?.genesisHash || LEGACY_GENESIS;
      const seenIds = new Set<string>();
      const missingPayloadIndices: number[] = [];

      for (let i = 0; i < chain.length; i++) {
        if (options?.signal?.aborted) {
          throw new Error('Computation aborted by caller.');
        }
        if (performance.now() > deadlineAt) {
          this.totalTimedOut++;
          throw new Error(`Bulk hash chain verification exceeded execution timeout (${timeoutMs}ms).`);
        }

        if (i > 0 && i % 50 === 0) {
          await new Promise<void>((r) => setImmediate(r));
        }

        const link = chain[i];
        if (!link || typeof link !== 'object') {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'VERIFICATION_ERROR';
          details = `Malformed chain item at index ${i}.`;
          break;
        }
        if (seenIds.has(link.record_id)) {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'DUPLICATE_RECORD';
          details = `Duplicate record_id '${link.record_id}' at index ${i}.`;
          break;
        }
        seenIds.add(link.record_id);

        if (link.index !== i) {
          const existsLater = chain.slice(i + 1).some((r) => r && r.index === i);
          valid = false;
          invalidLinkIndex = i;
          errorStatus = existsLater ? 'INVALID_SEQUENCE' : 'MISSING_RECORD';
          details = existsLater
            ? `Out-of-order sequence index ${link.index} at position ${i} (expected ${i}).`
            : `Missing sequence index ${i} before index ${link.index}.`;
          break;
        }

        if (!HEX64_REGEX.test(link.payload_sha256)) {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'INVALID_PAYLOAD_HASH';
          details = `Invalid payload_sha256 format at index ${i}.`;
          break;
        }
        if (!HEX64_REGEX.test(link.current_link_hash)) {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'INVALID_LINK_HASH';
          details = `Invalid current_link_hash format at index ${i}.`;
          break;
        }

        if (i === 0) {
          const validGenesis = options?.genesisHash
            ? link.previous_link_hash === options.genesisHash
            : link.previous_link_hash === DEFAULT_ZERO_GENESIS ||
              link.previous_link_hash === LEGACY_GENESIS;
          if (!validGenesis) {
            valid = false;
            invalidLinkIndex = 0;
            errorStatus = 'INVALID_GENESIS';
            details = 'Genesis previous_link_hash mismatch at index 0.';
            break;
          }
        } else if (link.previous_link_hash !== prevHash) {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'BROKEN_CHAIN';
          details = `Broken link at index ${i}: expected ${prevHash.slice(0, 16)}..., received ${String(link.previous_link_hash).slice(0, 16)}...`;
          break;
        }

        if (link.payload !== undefined && link.payload !== null && typeof link.payload === 'object') {
          const computedPayloadHash = crypto
            .createHash('sha256')
            .update(JSON.stringify(sortJsonKeys(link.payload)))
            .digest('hex');
          if (computedPayloadHash.toLowerCase() !== link.payload_sha256.toLowerCase()) {
            valid = false;
            invalidLinkIndex = i;
            errorStatus = 'INVALID_PAYLOAD_HASH';
            details = `Canonical payload hash mismatch at index ${i}.`;
            break;
          }
        } else {
          missingPayloadIndices.push(i);
        }

        const expected = crypto
          .createHash('sha256')
          .update(`${link.index}:${link.record_id}:${link.previous_link_hash}:${link.payload_sha256}`)
          .digest('hex');

        if (link.current_link_hash.toLowerCase() !== expected.toLowerCase()) {
          valid = false;
          invalidLinkIndex = i;
          errorStatus = 'INVALID_LINK_HASH';
          details = `Link hash mismatch at index ${i}.`;
          break;
        }

        prevHash = link.current_link_hash;
      }

      if (valid && missingPayloadIndices.length > 0) {
        return {
          valid: false,
          total_links_verified: chain.length - missingPayloadIndices.length,
          invalid_link_index: missingPayloadIndices[0],
          error_status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
          details: `Original canonical payload unavailable for ${missingPayloadIndices.length} record(s); canonical payload SHA-256 recomputation could not be completed.`,
          missing_payload_indices: missingPayloadIndices,
          verification_scope: 'INCOMPLETE_MISSING_PAYLOAD',
          checks_passed: [
            'SEQUENCE_CONTINUITY',
            'DUPLICATE_CHECK',
            'GENESIS_CHECK',
            'PREDECESSOR_HASH_LINKAGE',
            'LINK_DIGEST_RECOMPUTATION',
          ],
          checks_incomplete: ['CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
          execution_mode: 'EVENT_LOOP_CHUNKED_POOL',
          duration_ms: Number((performance.now() - startMs).toFixed(2)),
        };
      }

      return {
        valid,
        total_links_verified: invalidLinkIndex === null ? chain.length : invalidLinkIndex,
        invalid_link_index: invalidLinkIndex,
        error_status: errorStatus,
        details,
        missing_payload_indices: missingPayloadIndices,
        verification_scope: valid ? 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN' : 'FAILED',
        checks_passed: valid
          ? [
              'SEQUENCE_CONTINUITY',
              'DUPLICATE_CHECK',
              'GENESIS_CHECK',
              'PREDECESSOR_HASH_LINKAGE',
              'LINK_DIGEST_RECOMPUTATION',
              'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION',
            ]
          : undefined,
        checks_incomplete: valid ? [] : undefined,
        execution_mode: 'EVENT_LOOP_CHUNKED_POOL',
        duration_ms: Number((performance.now() - startMs).toFixed(2)),
      };
    } catch (err) {
      if (!(err instanceof Error && /timed out|aborted/i.test(err.message))) {
        this.totalFailed++;
      }
      throw err;
    } finally {
      release();
    }
  }

  /**
   * Computes deterministic Merkle root & composite digests for executive audit reports.
   * Offloads large digest batches (>= 500 hashes) to persistent worker threads.
   */
  public async computeReportDigests(
    payload: ReportDigestComputationPayload,
    options?: { timeoutMs?: number; isolateInWorkerThread?: boolean }
  ): Promise<ReportDigestComputationResult> {
    if (!payload || !payload.run_id) {
      throw new Error('Invalid report computation payload: run_id required.');
    }
    if (payload.evidence_hashes && payload.evidence_hashes.length > 5000) {
      throw new Error('Evidence hash count exceeds 5000 item limit.');
    }

    const timeoutMs = options?.timeoutMs ?? 10000;
    const { release, deadlineAt } = await this.acquireSlot(timeoutMs);
    const startMs = performance.now();

    try {
      if (
        options?.isolateInWorkerThread ||
        (payload.evidence_hashes && payload.evidence_hashes.length >= 500)
      ) {
        const remainingMs = Math.max(25, Math.floor(deadlineAt - performance.now()));
        const workerRes = await this.runInWorkerPool<
          Omit<ReportDigestComputationResult, 'duration_ms'>
        >('COMPUTE_DIGESTS', payload, remainingMs);
        return {
          ...workerRes,
          duration_ms: Number((performance.now() - startMs).toFixed(2)),
        };
      }

      await new Promise<void>((r) => setImmediate(r));
      if (performance.now() > deadlineAt) {
        this.totalTimedOut++;
        throw new Error(`Report digest computation timed out after ${timeoutMs}ms.`);
      }

      const sortedActors = [...(payload.actor_ids || [])].sort();
      const actorsHash = crypto
        .createHash('sha256')
        .update(sortedActors.join(','))
        .digest('hex');

      let currentLevel =
        payload.evidence_hashes && payload.evidence_hashes.length > 0
          ? [...payload.evidence_hashes]
          : [crypto.createHash('sha256').update('EMPTY_EVIDENCE').digest('hex')];

      while (currentLevel.length > 1) {
        const nextLevel: string[] = [];
        for (let i = 0; i < currentLevel.length; i += 2) {
          const left = currentLevel[i];
          const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : left;
          const combined = crypto
            .createHash('sha256')
            .update(`${left}:${right}`)
            .digest('hex');
          nextLevel.push(combined);
        }
        currentLevel = nextLevel;
      }
      const evidenceMerkleRoot = currentLevel[0];

      const compositeSha256 = crypto
        .createHash('sha256')
        .update(
          `${payload.run_id}:${payload.scenario_id}:${actorsHash}:${evidenceMerkleRoot}:${(payload.event_ids || []).length}`
        )
        .digest('hex');

      return {
        run_id: payload.run_id,
        composite_sha256: compositeSha256,
        evidence_merkle_root: evidenceMerkleRoot,
        actors_hash: actorsHash,
        duration_ms: Number((performance.now() - startMs).toFixed(2)),
      };
    } finally {
      release();
    }
  }

  /**
   * Reconstructs causal forensic clusters across nodes and edges in O(V + E).
   * Offloads larger graphs (>= 200 nodes or >= 600 edges) to persistent worker threads.
   */
  public async computeForensicClusters(
    nodes: ForensicNode[],
    edges: ForensicEdge[],
    options?: { timeoutMs?: number; isolateInWorkerThread?: boolean }
  ): Promise<ForensicClusterResult> {
    if (!Array.isArray(nodes) || !Array.isArray(edges)) {
      throw new Error('Invalid forensic graph input: nodes and edges arrays required.');
    }
    if (nodes.length > 500 || edges.length > 2000) {
      throw new Error('Forensic graph dimensions exceed computation limit (500 nodes / 2000 edges).');
    }

    const timeoutMs = options?.timeoutMs ?? 10000;
    const { release, deadlineAt } = await this.acquireSlot(timeoutMs);
    const startMs = performance.now();

    try {
      if (options?.isolateInWorkerThread || nodes.length >= 200 || edges.length >= 600) {
        const remainingMs = Math.max(25, Math.floor(deadlineAt - performance.now()));
        const workerRes = await this.runInWorkerPool<
          Omit<ForensicClusterResult, 'duration_ms'>
        >('FORENSIC_CLUSTERS', { nodes, edges }, remainingMs);
        return {
          ...workerRes,
          duration_ms: Number((performance.now() - startMs).toFixed(2)),
        };
      }

      await new Promise<void>((r) => setImmediate(r));
      if (performance.now() > deadlineAt) {
        this.totalTimedOut++;
        throw new Error(`Forensic cluster computation timed out after ${timeoutMs}ms.`);
      }

      const adjacency = new Map<string, Set<string>>();
      for (const n of nodes) {
        adjacency.set(n.id, new Set());
      }

      for (const e of edges) {
        if (!adjacency.has(e.source)) adjacency.set(e.source, new Set());
        if (!adjacency.has(e.target)) adjacency.set(e.target, new Set());
        adjacency.get(e.source)!.add(e.target);
        adjacency.get(e.target)!.add(e.source);
      }

      const visited = new Set<string>();
      const clusters: Array<{ cluster_id: string; member_ids: string[]; primary_actor_id?: string }> = [];
      let cIdx = 1;

      for (const n of nodes) {
        if (visited.has(n.id)) continue;
        const members: string[] = [];
        const queue = [n.id];
        let head = 0;
        visited.add(n.id);

        while (head < queue.length) {
          const curr = queue[head++];
          members.push(curr);
          const neighbors = adjacency.get(curr) || new Set();
          for (const neighbor of neighbors) {
            if (!visited.has(neighbor)) {
              visited.add(neighbor);
              queue.push(neighbor);
            }
          }
        }

        const primaryActor = members.find((id) => id.startsWith('AGT-') || id.startsWith('SIM-AGT-'));
        clusters.push({
          cluster_id: `CLUSTER_${cIdx++}`,
          member_ids: members,
          primary_actor_id: primaryActor,
        });
      }

      const isolatedNodes = nodes
        .filter((n) => (adjacency.get(n.id)?.size || 0) === 0)
        .map((n) => n.id);

      const maxEdges = nodes.length > 1 ? (nodes.length * (nodes.length - 1)) / 2 : 1;
      const density = Math.min(1, Number((edges.length / maxEdges).toFixed(3)));

      return {
        clusters,
        isolated_nodes: isolatedNodes,
        total_edges: edges.length,
        density,
        duration_ms: Number((performance.now() - startMs).toFixed(2)),
      };
    } finally {
      release();
    }
  }

  public async shutdown(): Promise<void> {
    this.isShuttingDown = true;
    if (this.loopProbeTimer) {
      clearTimeout(this.loopProbeTimer);
      this.loopProbeTimer = null;
    }
    if (this.idleWorkerSweepTimer) {
      clearTimeout(this.idleWorkerSweepTimer);
      this.idleWorkerSweepTimer = null;
    }
    if (this.delayHistogram) {
      try {
        this.delayHistogram.disable();
      } catch {
        // Ignore
      }
    }
    for (const job of this.jobQueue) {
      clearTimeout(job.timer);
      job.reject(new Error('Backend computation pool shutdown in progress.'));
    }
    this.jobQueue = [];

    for (const [jobId, pending] of this.pendingWorkerJobs.entries()) {
      clearTimeout(pending.timer);
      pending.cleanupAbort();
      pending.reject(new Error('Backend computation pool shutdown in progress.'));
      this.pendingWorkerJobs.delete(jobId);
    }

    const entries = [...this.poolWorkers];
    this.poolWorkers = [];
    await Promise.all(entries.map((entry) => entry.worker.terminate().catch(() => 0)));
  }

  public resetForTests(): void {
    this.isShuttingDown = false;
    if (this.idleWorkerSweepTimer) {
      clearTimeout(this.idleWorkerSweepTimer);
      this.idleWorkerSweepTimer = null;
    }
    for (const job of this.jobQueue) {
      clearTimeout(job.timer);
    }
    this.jobQueue = [];
    for (const [jobId, pending] of this.pendingWorkerJobs.entries()) {
      clearTimeout(pending.timer);
      pending.cleanupAbort();
      this.pendingWorkerJobs.delete(jobId);
    }
    const oldWorkers = [...this.poolWorkers];
    this.poolWorkers = [];
    for (const entry of oldWorkers) {
      void entry.worker.terminate().catch(() => 0);
    }
    this.activeJobs = 0;
    this.totalCompleted = 0;
    this.totalRejected = 0;
    this.totalTimedOut = 0;
    this.totalFailed = 0;
    this.reusedWorkerExecutions = 0;
    this.workerRestarts = 0;
    this.queueWaitSampleCount = 0;
    this.totalQueueWaitMs = 0;
  }

  public getPoolMetrics(): PoolMetrics {
    const mem = process.memoryUsage();
    const busyCount = this.poolWorkers.filter((w) => w.busy).length;
    const avgWaitMs =
      this.queueWaitSampleCount > 0
        ? Number((this.totalQueueWaitMs / this.queueWaitSampleCount).toFixed(2))
        : 0;
    return {
      execution_mode: 'WORKER_THREAD_HYBRID_POOL',
      worker_threads_supported: typeof Worker === 'function',
      active_jobs: this.activeJobs,
      queued_jobs: this.jobQueue.length,
      max_concurrency: this.maxConcurrency,
      max_queue_size: this.maxQueueSize,
      pool_size: this.poolWorkers.length,
      busy_workers: busyCount,
      reused_worker_executions: this.reusedWorkerExecutions,
      worker_restarts: this.workerRestarts,
      avg_queue_wait_ms: avgWaitMs,
      total_jobs_completed: this.totalCompleted,
      total_jobs_rejected: this.totalRejected,
      total_jobs_timed_out: this.totalTimedOut,
      total_jobs_failed: this.totalFailed,
      last_measured_event_loop_delay_ms: this.lastLoopDelayMs,
      event_loop_utilization: this.lastUtilization,
      memory_usage_mb: {
        rss: Number((mem.rss / 1_048_576).toFixed(1)),
        heapUsed: Number((mem.heapUsed / 1_048_576).toFixed(1)),
      },
      is_shutting_down: this.isShuttingDown,
    };
  }
}

export const backendComputationPool = BackendComputationPool.getInstance();
