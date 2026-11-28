/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  executeAggregateEvents,
  executeCorrelationGraph,
  executeEvidenceIntegrity,
  executeRiskAnalysis,
} from './analyticsWorker';
import type {
  AggregateEventsPayload,
  AggregateEventsResult,
  BaseWorkerRequest,
  BaseWorkerResponse,
  CorrelationGraphPayload,
  CorrelationGraphResult,
  EvidenceIntegrityPayload,
  EvidenceIntegrityResult,
  RiskAnalysisPayload,
  RiskAnalysisResult,
  WorkerHealthStatus,
  WorkerTaskState,
  WorkerTaskType,
} from './workerTypes';

export type WorkerTaskPriority = 'HIGH' | 'NORMAL' | 'LOW';

export interface WorkerExecuteOptions {
  timeoutMs?: number;
  queueTimeoutMs?: number;
  priority?: WorkerTaskPriority;
  signal?: AbortSignal;
  transferables?: Transferable[];
}

interface WorkerSlot {
  id: number;
  worker: Worker;
  activeCount: number;
  failed: boolean;
}

interface TrackedTask {
  id: string;
  type: WorkerTaskType;
  payload: unknown;
  priority: WorkerTaskPriority;
  timeoutMs: number;
  state: WorkerTaskState;
  enqueuedAt: number;
  startedAt?: number;
  slotId?: number;
  transferables?: Transferable[];
  signal?: AbortSignal;
  abortHandler?: () => void;
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
  taskTimer?: ReturnType<typeof setTimeout>;
  queueTimer?: ReturnType<typeof setTimeout>;
}

const ALLOWED_TASK_TYPES: ReadonlySet<WorkerTaskType> = new Set([
  'AGGREGATE_EVENTS',
  'CORRELATION_GRAPH',
  'RISK_ANALYSIS',
  'EVIDENCE_INTEGRITY_CHECK',
]);

const SENSITIVE_PATTERNS = [
  /admin[_-]?key/i,
  /session[_-]?secret/i,
  /authorization/i,
  /bearer\s+[a-z0-9]/i,
  /eyjhbgcio/i, // JWT header start
];

const PRIORITY_RANK: Record<WorkerTaskPriority, number> = {
  HIGH: 0,
  NORMAL: 1,
  LOW: 2,
};

export class AnalyticsWorkerBridge {
  private static instance: AnalyticsWorkerBridge | null = null;
  private worker: Worker | null = null; // Primary slot alias preserved for compatibility
  private workerPool: WorkerSlot[] = [];
  private isTestInjectedWorker = false;
  private workerFailed = false;
  private healthState: WorkerHealthStatus = 'IDLE';

  private activeTasks = new Map<string, TrackedTask>();
  private taskQueue: TrackedTask[] = [];

  private maxConcurrency = 4;
  private maxPoolWorkers = 4;
  private maxQueueLength = 32;
  private defaultTaskTimeoutMs = 8000;
  private defaultQueueTimeoutMs = 5000;
  private requestCounter = 0;

  private totalExecuted = 0;
  private totalTimedOut = 0;
  private totalCancelled = 0;
  private totalRejected = 0;
  private workerRestarts = 0;
  private recentCrashTimestamps: number[] = [];
  private totalDurationMs = 0;

  private constructor() {
    this.maxPoolWorkers =
      typeof navigator !== 'undefined' && typeof navigator.hardwareConcurrency === 'number'
        ? Math.min(4, Math.max(1, navigator.hardwareConcurrency))
        : 2;
    this.initWorker();
  }

  public static getInstance(): AnalyticsWorkerBridge {
    if (!AnalyticsWorkerBridge.instance) {
      AnalyticsWorkerBridge.instance = new AnalyticsWorkerBridge();
    }
    return AnalyticsWorkerBridge.instance;
  }

  private attachWorkerHandlers(worker: Worker, slotId = 0): void {
    const slot: WorkerSlot = {
      id: slotId,
      worker,
      activeCount: 0,
      failed: false,
    };

    const existingIdx = this.workerPool.findIndex((s) => s.id === slotId);
    if (existingIdx >= 0) {
      this.workerPool[existingIdx] = slot;
    } else {
      this.workerPool.push(slot);
    }

    if (slotId === 0 || !this.worker) {
      this.worker = worker;
    }
    this.workerFailed = false;
    this.healthState = 'IDLE';

    worker.onmessage = (event: MessageEvent<BaseWorkerResponse>) => {
      this.handleWorkerResponse(event?.data);
    };

    worker.onerror = (err: { message?: string }) => {
      this.handleWorkerError(err?.message || 'Worker runtime error', slot.id);
    };
  }

  private spawnRealWorker(slotId: number): WorkerSlot | null {
    if (typeof window === 'undefined' || typeof Worker === 'undefined') {
      return null;
    }
    try {
      const worker = new Worker(new URL('./analyticsWorker.ts', import.meta.url), {
        type: 'module',
      });
      this.attachWorkerHandlers(worker, slotId);
      return this.workerPool.find((s) => s.id === slotId) ?? null;
    } catch {
      return null;
    }
  }

  private initWorker(): void {
    this.isTestInjectedWorker = false;
    if (typeof window === 'undefined' || typeof Worker === 'undefined') {
      this.workerFailed = true;
      this.healthState = 'UNAVAILABLE';
      return;
    }

    const first = this.spawnRealWorker(0);
    if (!first) {
      this.workerFailed = true;
      this.healthState = 'UNAVAILABLE';
    }
  }

  /**
   * Test/diagnostic helper for attaching a synthetic Worker instance and resetting pool state.
   */
  public setWorkerForTests(worker: Worker | null): void {
    this.resetState(false);
    if (worker) {
      this.isTestInjectedWorker = true;
      this.attachWorkerHandlers(worker, 0);
    } else {
      this.initWorker();
    }
  }

  public resetForTests(): void {
    this.resetState(true);
  }

  private resetState(reinit: boolean): void {
    for (const slot of this.workerPool) {
      try {
        slot.worker.terminate();
      } catch {
        // Ignore
      }
    }
    this.workerPool = [];
    this.worker = null;
    this.isTestInjectedWorker = false;

    for (const task of this.activeTasks.values()) {
      if (task.taskTimer) clearTimeout(task.taskTimer);
      if (task.signal && task.abortHandler) {
        task.signal.removeEventListener('abort', task.abortHandler);
      }
    }
    this.activeTasks.clear();

    for (const task of this.taskQueue) {
      if (task.queueTimer) clearTimeout(task.queueTimer);
      if (task.signal && task.abortHandler) {
        task.signal.removeEventListener('abort', task.abortHandler);
      }
    }
    this.taskQueue = [];

    this.totalExecuted = 0;
    this.totalTimedOut = 0;
    this.totalCancelled = 0;
    this.totalRejected = 0;
    this.workerRestarts = 0;
    this.recentCrashTimestamps = [];
    this.totalDurationMs = 0;
    this.workerFailed = false;
    this.healthState = 'IDLE';

    if (reinit) {
      this.initWorker();
    }
  }

  private validateResponseShape(type: WorkerTaskType, result: unknown): boolean {
    if (!result || typeof result !== 'object' || Array.isArray(result)) {
      return false;
    }
    const obj = result as Record<string, unknown>;
    switch (type) {
      case 'AGGREGATE_EVENTS':
        return typeof obj.totalCount === 'number' && Array.isArray(obj.timeBuckets);
      case 'CORRELATION_GRAPH':
        return typeof obj.densityScore === 'number' && Array.isArray(obj.isolatedNodeIds);
      case 'RISK_ANALYSIS':
        return (
          typeof obj.averageRisk === 'number' &&
          obj.actorRiskScores !== null &&
          typeof obj.actorRiskScores === 'object'
        );
      case 'EVIDENCE_INTEGRITY_CHECK':
        return (
          typeof obj.verified === 'boolean' &&
          typeof obj.status === 'string' &&
          typeof obj.recordsVerified === 'number'
        );
      default:
        return false;
    }
  }

  private releaseSlotUsage(slotId?: number): void {
    if (slotId === undefined) return;
    const slot = this.workerPool.find((s) => s.id === slotId);
    if (slot) {
      slot.activeCount = Math.max(0, slot.activeCount - 1);
    }
  }

  private cleanupTaskListeners(task: TrackedTask): void {
    if (task.taskTimer) clearTimeout(task.taskTimer);
    if (task.queueTimer) clearTimeout(task.queueTimer);
    if (task.signal && task.abortHandler) {
      task.signal.removeEventListener('abort', task.abortHandler);
    }
  }

  private handleWorkerResponse(response: BaseWorkerResponse): void {
    if (
      !response ||
      typeof response !== 'object' ||
      typeof response.id !== 'string' ||
      !ALLOWED_TASK_TYPES.has(response.type) ||
      typeof response.success !== 'boolean' ||
      typeof response.durationMs !== 'number' ||
      !Number.isFinite(response.durationMs)
    ) {
      return;
    }

    const task = this.activeTasks.get(response.id);
    if (!task) {
      return;
    }

    if (response.type !== task.type) {
      this.cleanupTaskListeners(task);
      this.activeTasks.delete(task.id);
      this.releaseSlotUsage(task.slotId);
      task.state = 'FAILED';
      task.reject(
        new Error(`Worker response type mismatch: expected ${task.type}, got ${response.type}.`)
      );
      this.dispatchNext();
      return;
    }

    if (task.state !== 'RUNNING') {
      this.activeTasks.delete(task.id);
      this.releaseSlotUsage(task.slotId);
      this.dispatchNext();
      return;
    }

    this.cleanupTaskListeners(task);
    this.activeTasks.delete(task.id);
    this.releaseSlotUsage(task.slotId);

    if (response.success) {
      if (!this.validateResponseShape(task.type, response.result)) {
        task.state = 'FAILED';
        task.reject(new Error(`Malformed worker result schema for task ${task.type}.`));
      } else {
        task.state = 'COMPLETED';
        this.totalExecuted++;
        this.totalDurationMs += response.durationMs;
        task.resolve(response.result);
      }
    } else {
      task.state = 'FAILED';
      task.reject(
        new Error(typeof response.error === 'string' ? response.error : 'Worker task execution failed')
      );
    }

    this.dispatchNext();
  }

  private handleWorkerError(reason: string, crashedSlotId = 0): void {
    const slotIdx = this.workerPool.findIndex((s) => s.id === crashedSlotId);
    const crashedSlot = slotIdx >= 0 ? this.workerPool[slotIdx] : null;
    if (crashedSlot) {
      try {
        crashedSlot.worker.terminate();
      } catch {
        // Ignore
      }
      this.workerPool.splice(slotIdx, 1);
    }

    // Fail tasks that were running on the crashed slot
    for (const [id, task] of this.activeTasks.entries()) {
      if (this.isTestInjectedWorker || task.slotId === crashedSlotId || task.slotId === undefined) {
        this.cleanupTaskListeners(task);
        task.state = 'FAILED';
        this.activeTasks.delete(id);
        task.reject(new Error(`Worker terminated due to error: ${reason}`));
      }
    }

    // For injected mock test workers, preserve legacy single-worker fail behavior cleanly
    if (this.isTestInjectedWorker) {
      this.worker = null;
      this.workerFailed = true;
      this.healthState = 'UNAVAILABLE';
      while (this.taskQueue.length > 0) {
        const queued = this.taskQueue.shift()!;
        this.cleanupTaskListeners(queued);
        queued.state = 'FAILED';
        queued.reject(new Error(`Worker unavailable: ${reason}`));
      }
      return;
    }

    // Attempt bounded crash recovery for real browser pool workers
    const now = Date.now();
    this.recentCrashTimestamps = this.recentCrashTimestamps.filter((ts) => now - ts < 30_000);
    this.recentCrashTimestamps.push(now);

    if (this.recentCrashTimestamps.length <= 3 && typeof window !== 'undefined' && typeof Worker !== 'undefined') {
      const replacement = this.spawnRealWorker(crashedSlotId);
      if (replacement) {
        this.workerRestarts++;
        this.worker = this.workerPool[0]?.worker ?? null;
        this.workerFailed = false;
        this.dispatchNext();
        return;
      }
    }

    if (this.workerPool.length === 0) {
      this.worker = null;
      this.workerFailed = true;
      this.healthState = 'UNAVAILABLE';
      while (this.taskQueue.length > 0) {
        const queued = this.taskQueue.shift()!;
        this.cleanupTaskListeners(queued);
        queued.state = 'FAILED';
        queued.reject(new Error(`Worker unavailable: ${reason}`));
      }
    } else {
      this.worker = this.workerPool[0].worker;
      this.dispatchNext();
    }
  }

  /**
   * Validates message schema and prevents secret leakage into workers.
   */
  private validateTaskSecurity<T>(type: WorkerTaskType, payload: T): void {
    if (!ALLOWED_TASK_TYPES.has(type)) {
      throw new Error(`Invalid worker task type: ${String(type)}`);
    }

    if (
      payload === null ||
      payload === undefined ||
      (typeof payload !== 'object' && typeof payload !== 'string')
    ) {
      throw new Error('Worker payload must be a valid non-null object.');
    }

    let str: string;
    try {
      str = typeof payload === 'string' ? payload : JSON.stringify(payload);
    } catch {
      throw new Error('Worker payload is not serializable.');
    }

    if (str.length > 2_097_152) {
      throw new Error('Worker payload exceeds maximum size limit (2MB).');
    }

    for (const pattern of SENSITIVE_PATTERNS) {
      if (pattern.test(str)) {
        throw new Error(
          'Security violation: sensitive credentials or session secrets detected in worker payload.'
        );
      }
    }
  }

  private selectLeastLoadedSlot(): WorkerSlot | null {
    if (this.workerPool.length === 0) return null;

    // Lazy scale real workers across hardwareConcurrency up to maxPoolWorkers when busy
    if (!this.isTestInjectedWorker) {
      const allBusy = this.workerPool.every((s) => s.activeCount > 0);
      if (allBusy && this.workerPool.length < this.maxPoolWorkers) {
        const usedIds = new Set(this.workerPool.map((s) => s.id));
        let nextId = 0;
        while (usedIds.has(nextId)) nextId++;
        const spawned = this.spawnRealWorker(nextId);
        if (spawned) return spawned;
      }
    }

    let best = this.workerPool[0];
    for (let i = 1; i < this.workerPool.length; i++) {
      if (this.workerPool[i].activeCount < best.activeCount) {
        best = this.workerPool[i];
      }
    }
    return best;
  }

  private enqueueByPriority(task: TrackedTask): void {
    const rank = PRIORITY_RANK[task.priority];
    if (rank === 0) {
      const insertAt = this.taskQueue.findIndex((t) => PRIORITY_RANK[t.priority] > 0);
      if (insertAt === -1) {
        this.taskQueue.push(task);
      } else {
        this.taskQueue.splice(insertAt, 0, task);
      }
      return;
    }
    this.taskQueue.push(task);
  }

  /**
   * Enqueues or immediately schedules a task on the bounded worker pool.
   */
  public async executeTask<T, R>(
    type: WorkerTaskType,
    payload: T,
    options?: WorkerExecuteOptions
  ): Promise<R> {
    if (options?.signal?.aborted) {
      throw new Error('Task aborted before scheduling.');
    }

    this.validateTaskSecurity(type, payload);

    const taskTimeoutMs = Math.max(20, options?.timeoutMs ?? this.defaultTaskTimeoutMs);
    const queueTimeoutMs = Math.max(20, options?.queueTimeoutMs ?? this.defaultQueueTimeoutMs);
    const priority = options?.priority ?? 'NORMAL';

    if (this.workerFailed || (!this.worker && this.workerPool.length === 0)) {
      return this.handleUnavailableFallback<T, R>(type, payload);
    }

    if (this.taskQueue.length >= this.maxQueueLength) {
      this.totalRejected++;
      throw new Error(
        `Worker queue full: backpressure applied (max ${this.maxQueueLength} queued tasks).`
      );
    }

    const id = `task_${Date.now()}_${++this.requestCounter}_${Math.random().toString(36).slice(2, 7)}`;

    return new Promise<R>((resolve, reject) => {
      const task: TrackedTask = {
        id,
        type,
        payload,
        priority,
        timeoutMs: taskTimeoutMs,
        state: 'QUEUED',
        enqueuedAt: performance.now(),
        transferables: options?.transferables,
        signal: options?.signal,
        resolve: resolve as (val: unknown) => void,
        reject,
      };

      if (options?.signal) {
        const onAbort = () => {
          this.cancelTask(id);
        };
        task.abortHandler = onAbort;
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      task.queueTimer = setTimeout(() => {
        const idx = this.taskQueue.findIndex((t) => t.id === id);
        if (idx !== -1) {
          this.taskQueue.splice(idx, 1);
          this.cleanupTaskListeners(task);
          task.state = 'TIMED_OUT';
          this.totalTimedOut++;
          reject(
            new Error(`Task ${id} timed out waiting in worker queue after ${queueTimeoutMs}ms.`)
          );
        }
      }, queueTimeoutMs);

      this.enqueueByPriority(task);
      this.dispatchNext();
    });
  }

  private dispatchNext(): void {
    if (this.workerFailed || (!this.worker && this.workerPool.length === 0)) return;

    while (this.activeTasks.size < this.maxConcurrency && this.taskQueue.length > 0) {
      const slot = this.selectLeastLoadedSlot();
      if (!slot) break;

      const task = this.taskQueue.shift()!;
      if (task.queueTimer) clearTimeout(task.queueTimer);

      if (task.signal?.aborted) {
        this.cleanupTaskListeners(task);
        task.state = 'CANCELLED';
        this.totalCancelled++;
        task.reject(new Error(`Task ${task.id} was cancelled before execution.`));
        continue;
      }

      task.state = 'RUNNING';
      task.startedAt = performance.now();
      task.slotId = slot.id;
      slot.activeCount++;
      const taskTimeoutMs = task.timeoutMs;

      task.taskTimer = setTimeout(() => {
        if (task.state === 'RUNNING') {
          this.cleanupTaskListeners(task);
          task.state = 'TIMED_OUT';
          this.totalTimedOut++;
          this.activeTasks.delete(task.id);
          this.releaseSlotUsage(slot.id);
          task.reject(
            new Error(`Worker task ${task.id} (${task.type}) timed out after ${taskTimeoutMs}ms.`)
          );
          this.dispatchNext();
        }
      }, taskTimeoutMs);

      this.activeTasks.set(task.id, task);
      this.healthState = 'BUSY';

      const request: BaseWorkerRequest = {
        id: task.id,
        type: task.type,
        payload: task.payload,
        timeoutMs: taskTimeoutMs,
      };
      try {
        if (task.transferables && task.transferables.length > 0) {
          slot.worker.postMessage(request, task.transferables);
        } else {
          slot.worker.postMessage(request);
        }
      } catch (err) {
        this.cleanupTaskListeners(task);
        this.activeTasks.delete(task.id);
        this.releaseSlotUsage(slot.id);
        task.state = 'FAILED';
        task.reject(err instanceof Error ? err : new Error('Worker postMessage failed.'));
      }
    }

    if (this.activeTasks.size === 0 && this.taskQueue.length === 0) {
      this.healthState = 'IDLE';
    }
  }

  /**
   * Cancellation support: cancels a queued or running task.
   */
  public cancelTask(id: string): boolean {
    const qIdx = this.taskQueue.findIndex((t) => t.id === id);
    if (qIdx !== -1) {
      const task = this.taskQueue.splice(qIdx, 1)[0];
      this.cleanupTaskListeners(task);
      task.state = 'CANCELLED';
      this.totalCancelled++;
      task.reject(new Error(`Task ${id} was cancelled before execution.`));
      return true;
    }

    const active = this.activeTasks.get(id);
    if (active && active.state === 'RUNNING') {
      this.cleanupTaskListeners(active);
      active.state = 'CANCELLED';
      this.totalCancelled++;
      this.activeTasks.delete(id);
      this.releaseSlotUsage(active.slotId);
      active.reject(new Error(`Task ${id} was cancelled during execution.`));
      this.dispatchNext();
      return true;
    }

    return false;
  }

  /**
   * Fail-safe execution when workers are unsupported or unavailable:
   * Only light tasks are permitted asynchronously on the main thread; expensive tasks fail closed.
   */
  private handleUnavailableFallback<T, R>(type: WorkerTaskType, payload: T): Promise<R> {
    return new Promise<R>((resolve, reject) => {
      setTimeout(() => {
        try {
          switch (type) {
            case 'AGGREGATE_EVENTS': {
              const p = payload as unknown as AggregateEventsPayload;
              if (!Array.isArray(p.events)) {
                reject(new Error('Invalid AGGREGATE_EVENTS payload: events array required.'));
                return;
              }
              if (p.events.length > 500) {
                reject(
                  new Error('WORKER_UNAVAILABLE: event aggregation dataset too large for main thread.')
                );
                return;
              }
              resolve(executeAggregateEvents(p) as unknown as R);
              return;
            }
            case 'RISK_ANALYSIS': {
              const p = payload as unknown as RiskAnalysisPayload;
              if (!Array.isArray(p.actors)) {
                reject(new Error('Invalid RISK_ANALYSIS payload: actors array required.'));
                return;
              }
              if (p.actors.length > 50) {
                reject(
                  new Error('WORKER_UNAVAILABLE: risk analysis actor count exceeds main thread limit.')
                );
                return;
              }
              resolve(executeRiskAnalysis(p) as unknown as R);
              return;
            }
            case 'CORRELATION_GRAPH': {
              const p = payload as unknown as CorrelationGraphPayload;
              if (!Array.isArray(p.nodes) || !Array.isArray(p.links)) {
                reject(
                  new Error('Invalid CORRELATION_GRAPH payload: nodes and links arrays required.')
                );
                return;
              }
              if (p.nodes.length > 30 || p.links.length > 60) {
                reject(
                  new Error('WORKER_UNAVAILABLE: correlation graph exceeds main thread fallback limit.')
                );
                return;
              }
              resolve(executeCorrelationGraph(p) as unknown as R);
              return;
            }
            case 'EVIDENCE_INTEGRITY_CHECK': {
              const p = payload as unknown as EvidenceIntegrityPayload;
              if (!Array.isArray(p.chain)) {
                reject(
                  new Error('Invalid EVIDENCE_INTEGRITY_CHECK payload: chain array required.')
                );
                return;
              }
              if (p.chain.length > 20) {
                reject(
                  new Error(
                    'WORKER_UNAVAILABLE: cryptographic chain verification requires worker isolation.'
                  )
                );
                return;
              }
              resolve(executeEvidenceIntegrity(p) as unknown as R);
              return;
            }
            default:
              reject(new Error(`Unsupported task type: ${String(type)}`));
          }
        } catch (err) {
          reject(err);
        }
      }, 0);
    });
  }

  private normalizeOptions(
    optionsOrTimeout?: number | WorkerExecuteOptions
  ): WorkerExecuteOptions | undefined {
    return typeof optionsOrTimeout === 'number'
      ? { timeoutMs: optionsOrTimeout }
      : optionsOrTimeout;
  }

  public async aggregateEvents(
    payload: AggregateEventsPayload,
    optionsOrTimeout?: number | WorkerExecuteOptions
  ): Promise<AggregateEventsResult> {
    return this.executeTask<AggregateEventsPayload, AggregateEventsResult>(
      'AGGREGATE_EVENTS',
      payload,
      this.normalizeOptions(optionsOrTimeout)
    );
  }

  public async analyzeCorrelationGraph(
    payload: CorrelationGraphPayload,
    optionsOrTimeout?: number | WorkerExecuteOptions
  ): Promise<CorrelationGraphResult> {
    return this.executeTask<CorrelationGraphPayload, CorrelationGraphResult>(
      'CORRELATION_GRAPH',
      payload,
      this.normalizeOptions(optionsOrTimeout)
    );
  }

  public async calculateRiskScores(
    payload: RiskAnalysisPayload,
    optionsOrTimeout?: number | WorkerExecuteOptions
  ): Promise<RiskAnalysisResult> {
    return this.executeTask<RiskAnalysisPayload, RiskAnalysisResult>(
      'RISK_ANALYSIS',
      payload,
      this.normalizeOptions(optionsOrTimeout)
    );
  }

  public async checkEvidenceIntegrity(
    payload: EvidenceIntegrityPayload,
    optionsOrTimeout?: number | WorkerExecuteOptions
  ): Promise<EvidenceIntegrityResult> {
    return this.executeTask<EvidenceIntegrityPayload, EvidenceIntegrityResult>(
      'EVIDENCE_INTEGRITY_CHECK',
      payload,
      this.normalizeOptions(optionsOrTimeout)
    );
  }

  public terminate(): void {
    for (const slot of this.workerPool) {
      try {
        slot.worker.terminate();
      } catch {
        // Ignore
      }
    }
    this.workerPool = [];
    this.worker = null;
    this.healthState = 'TERMINATED';

    for (const task of this.activeTasks.values()) {
      this.cleanupTaskListeners(task);
      task.state = 'CANCELLED';
      task.reject(new Error('Worker terminated by bridge.'));
    }
    this.activeTasks.clear();

    for (const task of this.taskQueue) {
      this.cleanupTaskListeners(task);
      task.state = 'CANCELLED';
      task.reject(new Error('Worker terminated by bridge.'));
    }
    this.taskQueue = [];
  }

  public getStatus(): {
    workerActive: boolean;
    workerFailed: boolean;
    healthState: WorkerHealthStatus;
    activeCount: number;
    queuedCount: number;
    maxConcurrency: number;
    maxQueueLength: number;
    workerPoolSize: number;
    maxPoolWorkers: number;
    workerRestarts: number;
    avgDurationMs: number;
    totalExecuted: number;
    totalTimedOut: number;
    totalCancelled: number;
    totalRejected: number;
  } {
    return {
      workerActive: (this.workerPool.length > 0 || Boolean(this.worker)) && !this.workerFailed,
      workerFailed: this.workerFailed,
      healthState: this.healthState,
      activeCount: this.activeTasks.size,
      queuedCount: this.taskQueue.length,
      maxConcurrency: this.maxConcurrency,
      maxQueueLength: this.maxQueueLength,
      workerPoolSize: this.workerPool.length,
      maxPoolWorkers: this.maxPoolWorkers,
      workerRestarts: this.workerRestarts,
      avgDurationMs:
        this.totalExecuted > 0
          ? Number((this.totalDurationMs / this.totalExecuted).toFixed(2))
          : 0,
      totalExecuted: this.totalExecuted,
      totalTimedOut: this.totalTimedOut,
      totalCancelled: this.totalCancelled,
      totalRejected: this.totalRejected,
    };
  }
}

export const analyticsWorkerBridge = AnalyticsWorkerBridge.getInstance();
