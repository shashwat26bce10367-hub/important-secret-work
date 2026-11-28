/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import { isProductionEnvironment } from '../../config.ts';
import {
  getSharedRedisAdapter,
  InMemoryRedisClusterAdapter,
  type RedisAdapter,
} from '../../security/redisClient.ts';
import { SecurityTelemetryService } from '../../security/securityTelemetryService.ts';

export type DurableJobStatus =
  | 'QUEUED'
  | 'LOCKED'
  | 'RUNNING'
  | 'RETRY_SCHEDULED'
  | 'COMPLETED'
  | 'FAILED'
  | 'DEAD_LETTERED'
  | 'CANCELLED';

export interface DurableJobRecord {
  job_id: string;
  idempotency_key: string;
  tenant_id: string;
  owner_agent_id: string;
  created_by: string;
  job_type: string;
  payload: Record<string, unknown>;
  status: DurableJobStatus;
  attempts: number;
  max_attempts: number;
  timeout_ms: number;
  base_backoff_ms: number;
  next_run_at: string;
  locked_by_worker: string | null;
  lock_token: string | null;
  lock_expires_at: string | null;
  last_error: string | null;
  result: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface DurableQueueHealth {
  backend_mode: 'REDIS_DURABLE_QUEUE' | 'LOCAL_DURABLE_FALLBACK' | 'UNCONFIGURED';
  status: 'OPERATIONAL' | 'DEGRADED' | 'BLOCKED' | 'CRITICAL';
  redis_connected: boolean;
  last_error: string | null;
  total_jobs: number;
  queued_jobs: number;
  running_jobs: number;
  completed_jobs: number;
  dead_letter_jobs: number;
  active_workers: number;
  stalled_jobs_recovered: number;
  idempotent_dedup_hits: number;
}

export interface DurableEnqueueInput {
  job_id?: string;
  idempotency_key: string;
  tenant_id: string;
  owner_agent_id: string;
  created_by: string;
  job_type: string;
  payload: Record<string, unknown>;
  max_attempts?: number;
  timeout_ms?: number;
  base_backoff_ms?: number;
}

export interface DurableQueueProvider {
  readonly backendMode: 'REDIS_DURABLE_QUEUE' | 'LOCAL_DURABLE_FALLBACK' | 'UNCONFIGURED';
  enqueue(input: DurableEnqueueInput): Promise<{ job: DurableJobRecord; deduplicated: boolean }>;
  getJob(jobId: string, tenantId: string): Promise<DurableJobRecord | null>;
  acquireLock(
    jobId: string,
    workerId: string,
    leaseMs: number
  ): Promise<{ acquired: boolean; lockToken: string | null }>;
  releaseLock(jobId: string, lockToken: string): Promise<boolean>;
  claimNextJob(workerId: string, leaseMs?: number): Promise<DurableJobRecord | null>;
  completeJob(
    jobId: string,
    workerId: string,
    lockToken: string,
    result: Record<string, unknown>
  ): Promise<DurableJobRecord | null>;
  failJob(
    jobId: string,
    workerId: string,
    lockToken: string,
    errorMessage: string
  ): Promise<DurableJobRecord | null>;
  cancelJob(jobId: string, tenantId: string, actor: string): Promise<DurableJobRecord | null>;
  recordWorkerHeartbeat(workerId: string, metadata?: Record<string, unknown>): Promise<void>;
  recoverStalledJobs(nowMs?: number): Promise<DurableJobRecord[]>;
  listDeadLetterJobs(tenantId?: string): Promise<DurableJobRecord[]>;
  getHealth(): Promise<DurableQueueHealth>;
}

const KEY_JOBS_HASH = 'tf:queue:jobs';
const KEY_IDEM_PREFIX = 'tf:queue:idem:';
const KEY_READY_LIST = 'tf:queue:ready';
const KEY_DLQ_LIST = 'tf:queue:dlq';
const KEY_LOCK_PREFIX = 'tf:queue:lock:';
const KEY_WORKERS_HASH = 'tf:queue:workers';

/**
 * Durable distributed queue backed by Redis (or isolated InMemoryRedisClusterAdapter
 * in local dev/test). Enforces idempotency, exponential backoff retries, DLQ,
 * distributed job locks, worker heartbeats, stalled-job recovery, and tenant isolation.
 */
export class RedisBackedDurableQueueProvider implements DurableQueueProvider {
  readonly backendMode: 'REDIS_DURABLE_QUEUE' | 'LOCAL_DURABLE_FALLBACK';
  private readonly adapter: RedisAdapter;
  private stalledRecoveredCount = 0;
  private idempotentDedupHits = 0;

  constructor(adapter: RedisAdapter, modeOverride?: 'REDIS_DURABLE_QUEUE' | 'LOCAL_DURABLE_FALLBACK') {
    this.adapter = adapter;
    this.backendMode =
      modeOverride ??
      (adapter.mode === 'REDIS_REMOTE' ? 'REDIS_DURABLE_QUEUE' : 'LOCAL_DURABLE_FALLBACK');
  }

  async enqueue(
    input: DurableEnqueueInput
  ): Promise<{ job: DurableJobRecord; deduplicated: boolean }> {
    const idemKey = `${KEY_IDEM_PREFIX}${input.tenant_id}:${input.idempotency_key}`;
    const existingJobId = await this.adapter.get(idemKey);
    if (existingJobId) {
      const existingRaw = await this.adapter.hget(KEY_JOBS_HASH, existingJobId);
      if (existingRaw) {
        this.idempotentDedupHits += 1;
        return { job: JSON.parse(existingRaw) as DurableJobRecord, deduplicated: true };
      }
    }

    const nowIso = new Date().toISOString();
    const jobId = input.job_id || `DJOB-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;

    // Atomically claim the idempotency key so duplicate concurrent submissions collapse cleanly
    const claimed = await this.adapter.set(idemKey, jobId, { nx: true, px: 24 * 3600 * 1000 });
    if (claimed !== 'OK') {
      const winnerId = await this.adapter.get(idemKey);
      if (winnerId) {
        const winnerRaw = await this.adapter.hget(KEY_JOBS_HASH, winnerId);
        if (winnerRaw) {
          this.idempotentDedupHits += 1;
          return { job: JSON.parse(winnerRaw) as DurableJobRecord, deduplicated: true };
        }
      }
    }

    const record: DurableJobRecord = {
      job_id: jobId,
      idempotency_key: input.idempotency_key,
      tenant_id: input.tenant_id || 'default',
      owner_agent_id: input.owner_agent_id,
      created_by: input.created_by,
      job_type: input.job_type,
      payload: input.payload,
      status: 'QUEUED',
      attempts: 0,
      max_attempts: Math.max(1, Math.min(input.max_attempts ?? 3, 10)),
      timeout_ms: Math.max(500, Math.min(input.timeout_ms ?? 30_000, 300_000)),
      base_backoff_ms: Math.max(50, Math.min(input.base_backoff_ms ?? 500, 60_000)),
      next_run_at: nowIso,
      locked_by_worker: null,
      lock_token: null,
      lock_expires_at: null,
      last_error: null,
      result: null,
      created_at: nowIso,
      updated_at: nowIso,
      completed_at: null,
    };

    await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(record));
    await this.adapter.lpush(KEY_READY_LIST, jobId);
    return { job: record, deduplicated: false };
  }

  async getJob(jobId: string, tenantId: string): Promise<DurableJobRecord | null> {
    const raw = await this.adapter.hget(KEY_JOBS_HASH, jobId);
    if (!raw) return null;
    const job = JSON.parse(raw) as DurableJobRecord;
    if (job.tenant_id !== tenantId) {
      SecurityTelemetryService.record({
        category: 'AUTHORIZATION_FAILURE',
        severity: 'HIGH',
        source_module: 'DURABLE_AGENT_QUEUE',
        agent_id: job.owner_agent_id,
        tenant_id: tenantId,
        resource: `JOB:${jobId}`,
        decision: 'DENY',
        summary: `Blocked cross-tenant durable job read for '${jobId}'.`,
      });
      return null;
    }
    return job;
  }

  async acquireLock(
    jobId: string,
    workerId: string,
    leaseMs: number
  ): Promise<{ acquired: boolean; lockToken: string | null }> {
    const lockToken = `${workerId}:${crypto.randomBytes(8).toString('hex')}`;
    const res = await this.adapter.set(`${KEY_LOCK_PREFIX}${jobId}`, lockToken, {
      nx: true,
      px: Math.max(500, leaseMs),
    });
    if (res !== 'OK') {
      return { acquired: false, lockToken: null };
    }
    return { acquired: true, lockToken };
  }

  async releaseLock(jobId: string, lockToken: string): Promise<boolean> {
    return this.adapter.evalAtomicReleaseLock(`${KEY_LOCK_PREFIX}${jobId}`, lockToken);
  }

  async claimNextJob(workerId: string, leaseMs = 30_000): Promise<DurableJobRecord | null> {
    const nowMs = Date.now();
    const len = await this.adapter.llen(KEY_READY_LIST);
    for (let i = 0; i < len; i += 1) {
      const jobId = await this.adapter.rpop(KEY_READY_LIST);
      if (!jobId) return null;

      const raw = await this.adapter.hget(KEY_JOBS_HASH, jobId);
      if (!raw) continue;
      const job = JSON.parse(raw) as DurableJobRecord;

      if (job.status !== 'QUEUED' && job.status !== 'RETRY_SCHEDULED') {
        continue;
      }

      if (Date.parse(job.next_run_at) > nowMs) {
        // Backoff window not elapsed yet; re-queue at tail
        await this.adapter.lpush(KEY_READY_LIST, jobId);
        continue;
      }

      const lock = await this.acquireLock(jobId, workerId, leaseMs);
      if (!lock.acquired || !lock.lockToken) {
        continue;
      }

      job.status = 'RUNNING';
      job.attempts += 1;
      job.locked_by_worker = workerId;
      job.lock_token = lock.lockToken;
      job.lock_expires_at = new Date(nowMs + leaseMs).toISOString();
      job.updated_at = new Date(nowMs).toISOString();
      await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(job));
      return job;
    }
    return null;
  }

  async completeJob(
    jobId: string,
    workerId: string,
    lockToken: string,
    result: Record<string, unknown>
  ): Promise<DurableJobRecord | null> {
    const raw = await this.adapter.hget(KEY_JOBS_HASH, jobId);
    if (!raw) return null;
    const job = JSON.parse(raw) as DurableJobRecord;
    if (job.locked_by_worker !== workerId || job.lock_token !== lockToken) {
      return null;
    }
    const nowIso = new Date().toISOString();
    job.status = 'COMPLETED';
    job.result = result;
    job.locked_by_worker = null;
    job.lock_token = null;
    job.lock_expires_at = null;
    job.updated_at = nowIso;
    job.completed_at = nowIso;
    await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(job));
    await this.releaseLock(jobId, lockToken);
    return job;
  }

  async failJob(
    jobId: string,
    workerId: string,
    lockToken: string,
    errorMessage: string
  ): Promise<DurableJobRecord | null> {
    const raw = await this.adapter.hget(KEY_JOBS_HASH, jobId);
    if (!raw) return null;
    const job = JSON.parse(raw) as DurableJobRecord;
    if (job.locked_by_worker !== workerId || job.lock_token !== lockToken) {
      return null;
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    job.last_error = errorMessage.slice(0, 500);
    job.locked_by_worker = null;
    job.lock_token = null;
    job.lock_expires_at = null;
    job.updated_at = nowIso;

    await this.releaseLock(jobId, lockToken);

    if (job.attempts < job.max_attempts) {
      const backoffMs = Math.min(job.base_backoff_ms * 2 ** (job.attempts - 1), 60_000);
      job.status = 'RETRY_SCHEDULED';
      job.next_run_at = new Date(nowMs + backoffMs).toISOString();
      await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(job));
      await this.adapter.lpush(KEY_READY_LIST, jobId);
    } else {
      job.status = 'DEAD_LETTERED';
      job.completed_at = nowIso;
      await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(job));
      await this.adapter.lpush(KEY_DLQ_LIST, jobId);
      SecurityTelemetryService.record({
        category: 'INCIDENT_RESPONSE',
        severity: 'MEDIUM',
        source_module: 'DURABLE_AGENT_QUEUE',
        agent_id: job.owner_agent_id,
        tenant_id: job.tenant_id,
        resource: `JOB:${jobId}`,
        decision: 'ALERT',
        summary: `Job '${jobId}' exhausted ${job.max_attempts} retries and moved to Dead-Letter Queue.`,
        metadata: { job_id: jobId, attempts: job.attempts, last_error: job.last_error },
      });
    }
    return job;
  }

  async cancelJob(
    jobId: string,
    tenantId: string,
    actor: string
  ): Promise<DurableJobRecord | null> {
    const job = await this.getJob(jobId, tenantId);
    if (!job) return null;
    if (job.status === 'COMPLETED' || job.status === 'DEAD_LETTERED') {
      return job;
    }
    const nowIso = new Date().toISOString();
    if (job.lock_token) {
      await this.releaseLock(jobId, job.lock_token);
    }
    job.status = 'CANCELLED';
    job.locked_by_worker = null;
    job.lock_token = null;
    job.lock_expires_at = null;
    job.last_error = `Cancelled by ${actor}`;
    job.updated_at = nowIso;
    job.completed_at = nowIso;
    await this.adapter.hset(KEY_JOBS_HASH, jobId, JSON.stringify(job));
    return job;
  }

  async recordWorkerHeartbeat(
    workerId: string,
    metadata?: Record<string, unknown>
  ): Promise<void> {
    await this.adapter.hset(
      KEY_WORKERS_HASH,
      workerId,
      JSON.stringify({
        worker_id: workerId,
        last_heartbeat_at: new Date().toISOString(),
        metadata: metadata ?? {},
      })
    );
  }

  /**
   * Startup & periodic recovery: detects RUNNING jobs whose lease has expired
   * (e.g. after worker crash/restart) and re-queues or dead-letters them safely.
   */
  async recoverStalledJobs(nowMs = Date.now()): Promise<DurableJobRecord[]> {
    const all = await this.adapter.hgetall(KEY_JOBS_HASH);
    const recovered: DurableJobRecord[] = [];
    for (const raw of Object.values(all)) {
      const job = JSON.parse(raw) as DurableJobRecord;
      if (job.status !== 'RUNNING') continue;
      const leaseExp = job.lock_expires_at ? Date.parse(job.lock_expires_at) : 0;
      if (leaseExp > nowMs) continue;

      if (job.lock_token) {
        await this.releaseLock(job.job_id, job.lock_token);
      }
      job.locked_by_worker = null;
      job.lock_token = null;
      job.lock_expires_at = null;
      job.updated_at = new Date(nowMs).toISOString();

      if (job.attempts < job.max_attempts) {
        job.status = 'RETRY_SCHEDULED';
        job.next_run_at = new Date(nowMs).toISOString();
        job.last_error = 'Recovered after worker crash or lease timeout.';
        await this.adapter.hset(KEY_JOBS_HASH, job.job_id, JSON.stringify(job));
        await this.adapter.lpush(KEY_READY_LIST, job.job_id);
      } else {
        job.status = 'DEAD_LETTERED';
        job.last_error = 'Exhausted retries during stalled-job crash recovery.';
        job.completed_at = new Date(nowMs).toISOString();
        await this.adapter.hset(KEY_JOBS_HASH, job.job_id, JSON.stringify(job));
        await this.adapter.lpush(KEY_DLQ_LIST, job.job_id);
      }

      this.stalledRecoveredCount += 1;
      recovered.push(job);
    }
    return recovered;
  }

  async listDeadLetterJobs(tenantId?: string): Promise<DurableJobRecord[]> {
    const ids = await this.adapter.lrange(KEY_DLQ_LIST, 0, 200);
    const results: DurableJobRecord[] = [];
    for (const id of ids) {
      const raw = await this.adapter.hget(KEY_JOBS_HASH, id);
      if (!raw) continue;
      const job = JSON.parse(raw) as DurableJobRecord;
      if (!tenantId || job.tenant_id === tenantId) {
        results.push(job);
      }
    }
    return results;
  }

  async getHealth(): Promise<DurableQueueHealth> {
    try {
      const ping = await this.adapter.ping(1500);
      if (!ping.ok) {
        return {
          backend_mode: this.backendMode,
          status: 'BLOCKED',
          redis_connected: false,
          last_error: ping.error ?? 'Redis PING failed for durable queue.',
          total_jobs: 0,
          queued_jobs: 0,
          running_jobs: 0,
          completed_jobs: 0,
          dead_letter_jobs: 0,
          active_workers: 0,
          stalled_jobs_recovered: this.stalledRecoveredCount,
          idempotent_dedup_hits: this.idempotentDedupHits,
        };
      }

      const all = await this.adapter.hgetall(KEY_JOBS_HASH);
      const workers = await this.adapter.hgetall(KEY_WORKERS_HASH);
      const jobs = Object.values(all).map((r) => JSON.parse(r) as DurableJobRecord);
      const nowMs = Date.now();
      const activeWorkers = Object.values(workers).filter((w) => {
        try {
          const parsed = JSON.parse(w) as { last_heartbeat_at?: string };
          return parsed.last_heartbeat_at
            ? nowMs - Date.parse(parsed.last_heartbeat_at) <= 60_000
            : false;
        } catch {
          return false;
        }
      }).length;

      return {
        backend_mode: this.backendMode,
        status: this.backendMode === 'REDIS_DURABLE_QUEUE' ? 'OPERATIONAL' : 'DEGRADED',
        redis_connected: this.backendMode === 'REDIS_DURABLE_QUEUE',
        last_error: null,
        total_jobs: jobs.length,
        queued_jobs: jobs.filter((j) => j.status === 'QUEUED' || j.status === 'RETRY_SCHEDULED').length,
        running_jobs: jobs.filter((j) => j.status === 'RUNNING').length,
        completed_jobs: jobs.filter((j) => j.status === 'COMPLETED').length,
        dead_letter_jobs: jobs.filter((j) => j.status === 'DEAD_LETTERED').length,
        active_workers: activeWorkers,
        stalled_jobs_recovered: this.stalledRecoveredCount,
        idempotent_dedup_hits: this.idempotentDedupHits,
      };
    } catch (err) {
      const errMsg =
        err instanceof Error ? err.message : 'Durable queue Redis backend unavailable.';
      return {
        backend_mode: this.backendMode,
        status: 'BLOCKED',
        redis_connected: false,
        last_error: errMsg,
        total_jobs: 0,
        queued_jobs: 0,
        running_jobs: 0,
        completed_jobs: 0,
        dead_letter_jobs: 0,
        active_workers: 0,
        stalled_jobs_recovered: this.stalledRecoveredCount,
        idempotent_dedup_hits: this.idempotentDedupHits,
      };
    }
  }
}

export class DurableQueueUnavailableError extends Error {
  readonly code = 'DURABLE_QUEUE_REDIS_REQUIRED';
  constructor(message: string) {
    super(message);
    this.name = 'DurableQueueUnavailableError';
  }
}

/**
 * Fail-closed durable queue provider used in production whenever Redis is unconfigured.
 * Prevents silent fallback to volatile process-local RAM in production.
 */
class UnconfiguredProductionDurableQueueProvider implements DurableQueueProvider {
  readonly backendMode = 'UNCONFIGURED' as const;

  private failClosed(op: string): never {
    SecurityTelemetryService.record({
      category: 'AUTHORIZATION_FAILURE',
      severity: 'CRITICAL',
      source_module: 'DURABLE_AGENT_QUEUE',
      resource: `QUEUE:${op}`,
      decision: 'DENY',
      summary: `Durable queue operation '${op}' rejected: TRUSTFABRIC_REDIS_URL is required in production.`,
    });
    throw new DurableQueueUnavailableError(
      `Durable agent queue operation '${op}' failed closed: TRUSTFABRIC_REDIS_URL must be configured in production (local RAM fallback is forbidden in production).`
    );
  }

  async enqueue(): Promise<{ job: DurableJobRecord; deduplicated: boolean }> {
    this.failClosed('enqueue');
  }
  async getJob(): Promise<DurableJobRecord | null> {
    this.failClosed('getJob');
  }
  async acquireLock(): Promise<{ acquired: boolean; lockToken: string | null }> {
    this.failClosed('acquireLock');
  }
  async releaseLock(): Promise<boolean> {
    this.failClosed('releaseLock');
  }
  async claimNextJob(): Promise<DurableJobRecord | null> {
    this.failClosed('claimNextJob');
  }
  async completeJob(): Promise<DurableJobRecord | null> {
    this.failClosed('completeJob');
  }
  async failJob(): Promise<DurableJobRecord | null> {
    this.failClosed('failJob');
  }
  async cancelJob(): Promise<DurableJobRecord | null> {
    this.failClosed('cancelJob');
  }
  async recordWorkerHeartbeat(): Promise<void> {
    this.failClosed('recordWorkerHeartbeat');
  }
  async recoverStalledJobs(): Promise<DurableJobRecord[]> {
    return [];
  }
  async listDeadLetterJobs(): Promise<DurableJobRecord[]> {
    return [];
  }
  async getHealth(): Promise<DurableQueueHealth> {
    return {
      backend_mode: 'UNCONFIGURED',
      status: 'BLOCKED',
      redis_connected: false,
      last_error: 'TRUSTFABRIC_REDIS_URL is not configured in production; durable queue failed closed.',
      total_jobs: 0,
      queued_jobs: 0,
      running_jobs: 0,
      completed_jobs: 0,
      dead_letter_jobs: 0,
      active_workers: 0,
      stalled_jobs_recovered: 0,
      idempotent_dedup_hits: 0,
    };
  }
}

const localFallbackRedis = new InMemoryRedisClusterAdapter();
const localFallbackQueue = new RedisBackedDurableQueueProvider(
  localFallbackRedis,
  'LOCAL_DURABLE_FALLBACK'
);
const unconfiguredProdQueue = new UnconfiguredProductionDurableQueueProvider();
let customQueueForTests: DurableQueueProvider | null = null;
let cachedRemoteQueue: { adapter: RedisAdapter; provider: DurableQueueProvider } | null = null;

export function setDurableQueueForTests(provider: DurableQueueProvider | null): void {
  customQueueForTests = provider;
}

export function getDurableQueueProvider(): DurableQueueProvider {
  if (customQueueForTests) {
    return customQueueForTests;
  }
  const shared = getSharedRedisAdapter();
  if (shared) {
    if (!cachedRemoteQueue || cachedRemoteQueue.adapter !== shared) {
      cachedRemoteQueue = {
        adapter: shared,
        provider: new RedisBackedDurableQueueProvider(shared, 'REDIS_DURABLE_QUEUE'),
      };
    }
    return cachedRemoteQueue.provider;
  }
  if (isProductionEnvironment()) {
    return unconfiguredProdQueue;
  }
  return localFallbackQueue;
}

export function resetLocalDurableQueueForTests(): void {
  localFallbackRedis.clear();
  cachedRemoteQueue = null;
}
