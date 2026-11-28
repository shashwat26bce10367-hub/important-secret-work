import type { TrustFabricStore } from '../../store.ts';
import {
  getDurableQueueProvider,
  type DurableJobRecord,
  type DurableQueueHealth,
} from './durableQueueAdapter.ts';
import { AgentRealtimeEventBus } from './agentRealtimeEventBus.ts';
import {
  AgentTaskRegistry,
  getMaxConcurrentAgentTasks,
  isTerminalTaskStatus,
} from './agentTaskRegistry.ts';
import type {
  AgentRuntimeActorContext,
  AgentRuntimeErrorCode,
  AgentRuntimeTaskRecord,
  TaskQueueSnapshot,
} from './agentRuntimeTypes.ts';

export const RETRYABLE_ERROR_CODES: readonly AgentRuntimeErrorCode[] = [
  'PROVIDER_ERROR',
  'PROVIDER_RATE_LIMITED',
  'AGENT_OFFLINE_OR_DISCONNECTED',
];

const MAX_QUEUE_DEPTH = 100;
const DEFAULT_MAX_RETRIES = 0;
const MAX_ALLOWED_RETRIES = 2;

let perAgentMaxConcurrentLimit = 1;
let coordinatorMaxConcurrentLimit = 2;
let retryBaseBackoffMs = 60;

export function setTaskQueueLimitsForTests(limits: {
  perAgentMaxConcurrent?: number | null;
  coordinatorMaxConcurrent?: number | null;
  retryBaseBackoffMs?: number | null;
} | null): void {
  if (!limits) {
    perAgentMaxConcurrentLimit = 1;
    coordinatorMaxConcurrentLimit = 2;
    retryBaseBackoffMs = 60;
    return;
  }
  if (
    typeof limits.perAgentMaxConcurrent === 'number' &&
    Number.isInteger(limits.perAgentMaxConcurrent) &&
    limits.perAgentMaxConcurrent >= 1
  ) {
    perAgentMaxConcurrentLimit = limits.perAgentMaxConcurrent;
  } else if (limits.perAgentMaxConcurrent === null) {
    perAgentMaxConcurrentLimit = 1;
  }

  if (
    typeof limits.coordinatorMaxConcurrent === 'number' &&
    Number.isInteger(limits.coordinatorMaxConcurrent) &&
    limits.coordinatorMaxConcurrent >= 1
  ) {
    coordinatorMaxConcurrentLimit = limits.coordinatorMaxConcurrent;
  } else if (limits.coordinatorMaxConcurrent === null) {
    coordinatorMaxConcurrentLimit = 2;
  }

  if (
    typeof limits.retryBaseBackoffMs === 'number' &&
    Number.isFinite(limits.retryBaseBackoffMs) &&
    limits.retryBaseBackoffMs >= 0
  ) {
    retryBaseBackoffMs = Math.min(limits.retryBaseBackoffMs, 2000);
  } else if (limits.retryBaseBackoffMs === null) {
    retryBaseBackoffMs = 60;
  }
}

export function isRetryableErrorCode(code: AgentRuntimeErrorCode | null): boolean {
  if (!code) return false;
  return RETRYABLE_ERROR_CODES.includes(code);
}

export interface QueuedTaskExecutionDescriptor {
  actorContext: AgentRuntimeActorContext;
  rawContext?: Record<string, unknown> | null;
  timeoutMs?: number;
  approvalId?: string | null;
  allowCoordinatorDelegation?: boolean;
}

export type QueueTaskExecutor = (
  store: TrustFabricStore,
  taskId: string,
  descriptor: QueuedTaskExecutionDescriptor
) => Promise<AgentRuntimeTaskRecord>;

interface StoreQueueState {
  descriptors: Map<string, QueuedTaskExecutionDescriptor>;
  executor: QueueTaskExecutor | null;
  retryTimers: Set<ReturnType<typeof setTimeout>>;
  shuttingDown: boolean;
  draining: boolean;
}

const queueStateByStore = new WeakMap<TrustFabricStore, StoreQueueState>();

function getQueueState(store: TrustFabricStore): StoreQueueState {
  let state = queueStateByStore.get(store);
  if (!state) {
    state = {
      descriptors: new Map<string, QueuedTaskExecutionDescriptor>(),
      executor: null,
      retryTimers: new Set<ReturnType<typeof setTimeout>>(),
      shuttingDown: false,
      draining: false,
    };
    queueStateByStore.set(store, state);
  }
  return state;
}

function getLimitForAgent(agentId: string): number {
  return agentId === 'AGT-COORD-001'
    ? coordinatorMaxConcurrentLimit
    : perAgentMaxConcurrentLimit;
}

export const AgentTaskQueue = {
  /**
   * Enqueues a task for bounded asynchronous execution.
   * Respects global concurrency limits and per-agent concurrency limits.
   * State is process-local in-memory (`PROCESS_LOCAL_RAM`).
   */
  enqueueTask(
    store: TrustFabricStore,
    task: AgentRuntimeTaskRecord,
    descriptor: QueuedTaskExecutionDescriptor,
    executor: QueueTaskExecutor
  ): { ok: true; queuePosition: number } | { ok: false; reason: string } {
    const state = getQueueState(store);
    if (state.shuttingDown) {
      return {
        ok: false,
        reason: 'Runtime task queue is shutting down and not accepting new tasks.',
      };
    }

    if (store.agentQueuedTaskIds.includes(task.taskId)) {
      return {
        ok: false,
        reason: `Task '${task.taskId}' is already queued.`,
      };
    }

    if (store.agentQueuedTaskIds.length >= MAX_QUEUE_DEPTH) {
      return {
        ok: false,
        reason: `Bounded task queue capacity (${MAX_QUEUE_DEPTH}) exceeded. Retry after queued tasks drain.`,
      };
    }

    state.executor = executor;
    state.descriptors.set(task.taskId, descriptor);
    store.agentQueuedTaskIds.push(task.taskId);

    if (task.status !== 'QUEUED') {
      AgentTaskRegistry.transitionStatus(task, 'QUEUED');
    } else {
      task.queueEnqueuedAt = new Date().toISOString();
    }

    const queuePosition = store.agentQueuedTaskIds.length;

    AgentRealtimeEventBus.emit(store, {
      eventType: 'task.queued',
      taskId: task.taskId,
      rootTaskId: task.rootTaskId,
      agentId: task.agentId,
      correlationId: task.correlationId,
      ownerActorKey: task.requestedByActorKey,
      payload: {
        status: task.status,
        queuePosition,
        retryCount: task.retryCount,
        maxRetries: task.maxRetries,
        globalActiveCount: store.activeAgentRuntimeTaskIds.size,
        globalMaxConcurrent: getMaxConcurrentAgentTasks(),
      },
    });

    queueMicrotask(() => {
      this.drainQueue(store);
    });

    return { ok: true, queuePosition };
  },

  removeFromQueue(store: TrustFabricStore, taskId: string): boolean {
    const state = getQueueState(store);
    state.descriptors.delete(taskId);
    const idx = store.agentQueuedTaskIds.indexOf(taskId);
    if (idx !== -1) {
      store.agentQueuedTaskIds.splice(idx, 1);
      return true;
    }
    return false;
  },

  /**
   * Dispatches as many queued tasks as global and per-agent concurrency limits allow.
   */
  drainQueue(store: TrustFabricStore): void {
    const state = getQueueState(store);
    if (state.shuttingDown || state.draining || !state.executor) {
      return;
    }
    state.draining = true;

    try {
      const globalMax = getMaxConcurrentAgentTasks();
      const executor = state.executor;

      let cursor = 0;
      while (cursor < store.agentQueuedTaskIds.length) {
        if (store.activeAgentRuntimeTaskIds.size >= globalMax) {
          break;
        }

        const taskId = store.agentQueuedTaskIds[cursor];
        const task = AgentTaskRegistry.getTask(store, taskId);
        const descriptor = state.descriptors.get(taskId);

        if (!task || !descriptor || isTerminalTaskStatus(task.status)) {
          store.agentQueuedTaskIds.splice(cursor, 1);
          state.descriptors.delete(taskId);
          continue;
        }

        const agentActive = AgentTaskRegistry.getActiveCountForAgent(
          store,
          task.agentId
        );
        const agentCap = getLimitForAgent(task.agentId);

        if (agentActive >= agentCap) {
          // Agent is busy at its per-agent cap; inspect next queued task for another agent
          cursor += 1;
          continue;
        }

        // Pop task and launch execution
        store.agentQueuedTaskIds.splice(cursor, 1);
        state.descriptors.delete(taskId);

        void this.runQueuedTask(store, taskId, descriptor, executor);
      }
    } finally {
      state.draining = false;
    }
  },

  async runQueuedTask(
    store: TrustFabricStore,
    taskId: string,
    descriptor: QueuedTaskExecutionDescriptor,
    executor: QueueTaskExecutor
  ): Promise<void> {
    const state = getQueueState(store);
    try {
      const finished = await executor(store, taskId, descriptor);

      // Controlled automatic retry ONLY for transient errors within bounded maxRetries
      if (
        !state.shuttingDown &&
        finished.status === 'FAILED' &&
        isRetryableErrorCode(finished.errorCode) &&
        finished.retryCount < Math.min(finished.maxRetries, MAX_ALLOWED_RETRIES)
      ) {
        finished.retryCount += 1;
        const previousErrorCode = finished.errorCode;
        const backoffMs = Math.min(
          retryBaseBackoffMs * Math.pow(2, finished.retryCount - 1),
          500
        );

        finished.completedAt = null;
        finished.durationMs = null;
        AgentTaskRegistry.transitionStatus(finished, 'QUEUED', {
          errorCode: null,
          errorMessage: `Scheduled bounded retry ${finished.retryCount}/${finished.maxRetries} after transient ${previousErrorCode}.`,
        });

        AgentRealtimeEventBus.emit(store, {
          eventType: 'task.queued',
          taskId: finished.taskId,
          rootTaskId: finished.rootTaskId,
          agentId: finished.agentId,
          correlationId: finished.correlationId,
          ownerActorKey: finished.requestedByActorKey,
          payload: {
            status: 'QUEUED',
            retryAttempt: finished.retryCount,
            maxRetries: finished.maxRetries,
            previousErrorCode,
            backoffMs,
          },
        });

        const timer = setTimeout(() => {
          state.retryTimers.delete(timer);
          if (state.shuttingDown || isTerminalTaskStatus(finished.status)) {
            return;
          }
          state.descriptors.set(finished.taskId, descriptor);
          if (!store.agentQueuedTaskIds.includes(finished.taskId)) {
            store.agentQueuedTaskIds.push(finished.taskId);
          }
          this.drainQueue(store);
        }, backoffMs);
        state.retryTimers.add(timer);
      }
    } catch {
      // Executor records terminal failure state directly on the task record
    } finally {
      queueMicrotask(() => {
        this.drainQueue(store);
      });
    }
  },

  /**
   * Returns an honest real-time snapshot of the process-local bounded task queue.
   */
  getQueueSnapshot(store: TrustFabricStore): TaskQueueSnapshot {
    const agentBusyCounts: Record<string, number> = {};
    for (const taskId of store.activeAgentRuntimeTaskIds) {
      const t = AgentTaskRegistry.getTask(store, taskId);
      if (t) {
        agentBusyCounts[t.agentId] = (agentBusyCounts[t.agentId] ?? 0) + 1;
      }
    }

    let pendingCount = 0;
    let queuedCount = 0;
    let runningCount = 0;
    let waitingCount = 0;
    let completedCount = 0;
    let failedCount = 0;
    let cancelledCount = 0;

    for (const t of store.agentRuntimeTasks) {
      if (t.status === 'PENDING') pendingCount += 1;
      else if (t.status === 'QUEUED') queuedCount += 1;
      else if (t.status === 'RUNNING') runningCount += 1;
      else if (
        t.status === 'WAITING_FOR_TOOL' ||
        t.status === 'WAITING_FOR_APPROVAL' ||
        t.status === 'AWAITING_INPUT'
      ) {
        waitingCount += 1;
      } else if (t.status === 'COMPLETED') completedCount += 1;
      else if (t.status === 'FAILED' || t.status === 'TIMED_OUT') failedCount += 1;
      else if (t.status === 'CANCELLED') cancelledCount += 1;
    }

    return {
      persistenceScope: 'PROCESS_LOCAL_RAM',
      persistenceDisclaimer:
        'Task queue, agent presence, and real-time event buffers are process-local in-memory state (not durable across server restarts or multi-instance clusters).',
      globalActiveCount: store.activeAgentRuntimeTaskIds.size,
      globalMaxConcurrent: getMaxConcurrentAgentTasks(),
      perAgentMaxConcurrent: perAgentMaxConcurrentLimit,
      coordinatorMaxConcurrent: coordinatorMaxConcurrentLimit,
      pendingCount,
      queuedCount,
      runningCount,
      waitingCount,
      completedCount,
      failedCount,
      cancelledCount,
      queuedTaskIds: [...store.agentQueuedTaskIds],
      agentBusyCounts,
      retryPolicy: {
        defaultMaxRetries: DEFAULT_MAX_RETRIES,
        maxAllowedRetries: MAX_ALLOWED_RETRIES,
        baseBackoffMs: retryBaseBackoffMs,
        retryableErrorCodes: [...RETRYABLE_ERROR_CODES],
      },
    };
  },

  /**
   * Graceful shutdown: stops retry timers, cancels queued and active tasks cleanly.
   */
  shutdownAll(store: TrustFabricStore, reason = 'Server shutting down gracefully.'): void {
    const state = getQueueState(store);
    state.shuttingDown = true;

    for (const timer of state.retryTimers) {
      clearTimeout(timer);
    }
    state.retryTimers.clear();
    state.descriptors.clear();

    const queuedCopy = [...store.agentQueuedTaskIds];
    store.agentQueuedTaskIds.length = 0;
    for (const taskId of queuedCopy) {
      const res = AgentTaskRegistry.cancelTask(store, taskId, reason);
      if (res.ok) {
        AgentRealtimeEventBus.emit(store, {
          eventType: 'task.cancelled',
          taskId: res.task.taskId,
          rootTaskId: res.task.rootTaskId,
          agentId: res.task.agentId,
          correlationId: res.task.correlationId,
          ownerActorKey: res.task.requestedByActorKey,
          payload: {
            reason,
            status: 'CANCELLED',
          },
        });
      }
    }

    const activeCopy = Array.from(store.activeAgentRuntimeTaskIds);
    for (const taskId of activeCopy) {
      const res = AgentTaskRegistry.cancelTask(store, taskId, reason);
      if (res.ok) {
        AgentRealtimeEventBus.emit(store, {
          eventType: 'task.cancelled',
          taskId: res.task.taskId,
          rootTaskId: res.task.rootTaskId,
          agentId: res.task.agentId,
          correlationId: res.task.correlationId,
          ownerActorKey: res.task.requestedByActorKey,
          payload: {
            reason,
            status: 'CANCELLED',
          },
        });
      }
    }
  },

  /**
   * Recovers any stalled jobs in the Redis-backed durable queue after crash/restart.
   */
  async recoverStalledDurableJobs(nowMs?: number): Promise<DurableJobRecord[]> {
    return getDurableQueueProvider().recoverStalledJobs(nowMs);
  },

  /**
   * Returns live health metrics from the durable queue backend.
   */
  async getDurableQueueHealth(): Promise<DurableQueueHealth> {
    return getDurableQueueProvider().getHealth();
  },
};
