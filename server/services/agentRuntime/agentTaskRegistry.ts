import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentExecutionMode,
  AgentProviderReadinessStatus,
  AgentRuntimeActorContext,
  AgentRuntimeDefinition,
  AgentRuntimeErrorCode,
  AgentRuntimeTaskRecord,
  AgentTaskStatus,
} from './agentRuntimeTypes.ts';

const MAX_STORED_TASKS = 250;
let maxConcurrentTasksLimit = 5;

const abortControllersByStore = new WeakMap<
  TrustFabricStore,
  Map<string, AbortController>
>();

function getAbortMap(store: TrustFabricStore): Map<string, AbortController> {
  let map = abortControllersByStore.get(store);
  if (!map) {
    map = new Map<string, AbortController>();
    abortControllersByStore.set(store, map);
  }
  return map;
}

export const TERMINAL_TASK_STATUSES: ReadonlySet<AgentTaskStatus> = new Set([
  'COMPLETED',
  'FAILED',
  'CANCELLED',
  'TIMED_OUT',
]);

export const ACTIVE_EXECUTION_STATUSES: ReadonlySet<AgentTaskStatus> = new Set([
  'RUNNING',
  'WAITING_FOR_TOOL',
  'WAITING_FOR_APPROVAL',
]);

export function isTerminalTaskStatus(status: AgentTaskStatus): boolean {
  return TERMINAL_TASK_STATUSES.has(status);
}

export function normalizeTaskObjective(objective: string): string {
  return objective.trim().toLowerCase().replace(/\s+/g, ' ');
}

export function setMaxConcurrentAgentTasksForTests(limit: number | null): void {
  maxConcurrentTasksLimit =
    limit !== null && Number.isInteger(limit) && limit >= 1 ? limit : 5;
}

export function getMaxConcurrentAgentTasks(): number {
  return maxConcurrentTasksLimit;
}

export const AgentTaskRegistry = {
  createTask(
    store: TrustFabricStore,
    params: {
      definition: AgentRuntimeDefinition;
      objective: string;
      taskCategory: string;
      sanitizedContextPreview: string | null;
      actorContext: AgentRuntimeActorContext;
      modelRequested: string;
      modelUsed: string;
      executionMode: AgentExecutionMode;
      providerReadiness: AgentProviderReadinessStatus;
      maxSteps: number;
      parentTaskId: string | null;
      rootTaskId: string | null;
      depth: number;
      initialStatus?: 'PENDING' | 'QUEUED';
      correlationId?: string | null;
      maxRetries?: number;
      idempotencyKey?: string | null;
    }
  ): AgentRuntimeTaskRecord {
    store.agentRuntimeSequence += 1;
    const seq = String(store.agentRuntimeSequence).padStart(4, '0');
    const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
    const taskId = `ATASK-${seq}-${rand}`;
    const nowIso = new Date().toISOString();
    const rootTaskId = params.rootTaskId ?? taskId;
    const correlationId =
      (params.correlationId && params.correlationId.trim()) || `COR-${rootTaskId}`;
    const maxRetries = Math.min(Math.max(Math.trunc(params.maxRetries ?? 0), 0), 2);
    const initialStatus = params.initialStatus ?? 'QUEUED';

    const record: AgentRuntimeTaskRecord = {
      taskId,
      correlationId,
      parentTaskId: params.parentTaskId,
      rootTaskId,
      depth: params.depth,
      agentId: params.definition.agentId,
      agentName: params.definition.name,
      agentRole: params.definition.role,
      taskCategory: params.taskCategory,
      objective: params.objective,
      sanitizedContextPreview: params.sanitizedContextPreview,
      status: initialStatus,
      partialCompletion: false,
      requestedByActor: params.actorContext.actor,
      requestedByActorKey: params.actorContext.actorKey,
      requestedByRole: params.actorContext.actorRole,
      modelRequested: params.modelRequested,
      modelUsed: params.modelUsed,
      executionMode: params.executionMode,
      providerReadiness: params.providerReadiness,
      persistenceScope: 'PROCESS_LOCAL_RAM',
      createdAt: nowIso,
      queueEnqueuedAt: initialStatus === 'QUEUED' ? nowIso : null,
      startedAt: null,
      completedAt: null,
      updatedAt: nowIso,
      durationMs: null,
      stepsExecuted: 0,
      maxSteps: params.maxSteps,
      toolCallsExecuted: 0,
      maxToolCalls: params.definition.limits.maxToolCalls,
      retryCount: 0,
      maxRetries,
      idempotencyKey: params.idempotencyKey?.trim() || null,
      pendingApprovalId: null,
      steps: [],
      toolInvocations: [],
      subtaskIds: [],
      subtaskSummaries: [],
      result: null,
      errorCode: null,
      errorMessage: null,
      cancellationReason: null,
      securityChecks: {
        delegateZeroIdentityVerified: false,
        delegateZeroCredentialVerified: false,
        stage7aPromptInjectionDecision: null,
        stage7aAssessmentId: null,
        stage7bToolsEvaluated: 0,
        stage7bToolsAllowed: 0,
        stage7bToolsDenied: 0,
        stage7cA2aMessagesRouted: 0,
        stage7cA2aMessagesVerified: 0,
        stage7dDlpDecision: null,
        stage7dDlpEventId: null,
        stage7fRiskScoreAtStart: null,
        auditRecordIds: [],
        oracleEvidenceIds: [],
        proofLoopDigest: null,
        evidenceIntegrityVerified: false,
        secretsRedacted: false,
        retrievedMemoryCount: 0,
        retrievedRagChunkCount: 0,
        memoryOrRagBlockedCount: 0,
        persistedMemoryId: null,
        citationsCount: 0,
        embeddingProvider: null,
      },
      resultDigest: null,
    };

    store.agentRuntimeTasks.unshift(record);
    if (store.agentRuntimeTasks.length > MAX_STORED_TASKS) {
      store.agentRuntimeTasks.length = MAX_STORED_TASKS;
    }

    return record;
  },

  getTask(store: TrustFabricStore, taskId: string): AgentRuntimeTaskRecord | null {
    return store.agentRuntimeTasks.find((t) => t.taskId === taskId) ?? null;
  },

  canOperatorAccessTask(
    actorContext: { actorKey: string; actorRole: string; permissions?: readonly string[] },
    task: AgentRuntimeTaskRecord
  ): boolean {
    if (
      actorContext.permissions?.includes('agent_runtime:admin') ||
      actorContext.actorRole === 'SUPER_ADMIN' ||
      actorContext.actorRole === 'SECURITY_ADMIN'
    ) {
      return true;
    }
    if (task.requestedByActorKey === 'system:autonomous-operations') {
      return true;
    }
    return task.requestedByActorKey === actorContext.actorKey;
  },

  listTasks(
    store: TrustFabricStore,
    filters?: {
      agentId?: string;
      status?: AgentTaskStatus;
      parentTaskId?: string;
      ownerActorKey?: string;
      includeAutonomousSystem?: boolean;
      limit?: number;
    }
  ): AgentRuntimeTaskRecord[] {
    const limit = Math.min(Math.max(filters?.limit ?? 50, 1), 100);
    return store.agentRuntimeTasks
      .filter((t) => {
        if (filters?.agentId && t.agentId !== filters.agentId) return false;
        if (filters?.status && t.status !== filters.status) return false;
        if (filters?.parentTaskId && t.parentTaskId !== filters.parentTaskId) return false;
        if (filters?.ownerActorKey) {
          const isOwn = t.requestedByActorKey === filters.ownerActorKey;
          const isAutonomousSystem =
            Boolean(filters.includeAutonomousSystem) &&
            t.requestedByActorKey === 'system:autonomous-operations';
          if (!isOwn && !isAutonomousSystem) {
            return false;
          }
        }
        return true;
      })
      .slice(0, limit);
  },

  getActiveCountForAgent(store: TrustFabricStore, agentId: string): number {
    let count = 0;
    for (const taskId of store.activeAgentRuntimeTaskIds) {
      const task = this.getTask(store, taskId);
      if (task && task.agentId === agentId) {
        count += 1;
      }
    }
    return count;
  },

  findActiveDuplicateTask(
    store: TrustFabricStore,
    params: {
      agentId: string;
      objective: string;
      parentTaskId: string | null;
      ownerActorKey: string;
    }
  ): AgentRuntimeTaskRecord | null {
    const normalized = normalizeTaskObjective(params.objective);
    return (
      store.agentRuntimeTasks.find(
        (t) =>
          !isTerminalTaskStatus(t.status) &&
          t.agentId === params.agentId &&
          t.parentTaskId === params.parentTaskId &&
          t.requestedByActorKey === params.ownerActorKey &&
          normalizeTaskObjective(t.objective) === normalized
      ) ?? null
    );
  },

  findTaskByIdempotencyKey(
    store: TrustFabricStore,
    params: {
      ownerActorKey: string;
      idempotencyKey: string;
    }
  ): AgentRuntimeTaskRecord | null {
    const trimmed = params.idempotencyKey.trim();
    if (!trimmed) return null;
    return (
      store.agentRuntimeTasks.find(
        (t) =>
          t.idempotencyKey === trimmed &&
          t.requestedByActorKey === params.ownerActorKey
      ) ?? null
    );
  },

  acquireExecutionSlot(
    store: TrustFabricStore,
    taskId: string,
    isChildSubtask = false
  ): { ok: true; controller: AbortController } | { ok: false; reason: string } {
    // Child subtasks spawned by an active Coordinator task share the root coordinator slot
    // so a single Coordinator delegation with 4 subtasks doesn't self-deadlock against maxConcurrent=5
    if (!isChildSubtask && store.activeAgentRuntimeTaskIds.size >= maxConcurrentTasksLimit) {
      return {
        ok: false,
        reason: `Concurrent agent task limit (${maxConcurrentTasksLimit}) reached. Wait for an active task to finish or cancel one before starting another.`,
      };
    }
    if (store.activeAgentRuntimeTaskIds.has(taskId)) {
      return {
        ok: false,
        reason: `Task '${taskId}' is already executing.`,
      };
    }
    const controller = new AbortController();
    store.activeAgentRuntimeTaskIds.add(taskId);
    getAbortMap(store).set(taskId, controller);
    return { ok: true, controller };
  },

  releaseExecutionSlot(store: TrustFabricStore, taskId: string): void {
    store.activeAgentRuntimeTaskIds.delete(taskId);
    getAbortMap(store).delete(taskId);
  },

  getAbortController(store: TrustFabricStore, taskId: string): AbortController | null {
    return getAbortMap(store).get(taskId) ?? null;
  },

  hasDuplicateSubtask(
    store: TrustFabricStore,
    parentTaskId: string,
    targetAgentId: string,
    objective: string
  ): boolean {
    const normalized = normalizeTaskObjective(objective);
    return store.agentRuntimeTasks.some(
      (t) =>
        t.parentTaskId === parentTaskId &&
        t.agentId === targetAgentId &&
        normalizeTaskObjective(t.objective) === normalized
    );
  },

  transitionStatus(
    task: AgentRuntimeTaskRecord,
    nextStatus: AgentTaskStatus,
    details?: {
      errorCode?: AgentRuntimeErrorCode | null;
      errorMessage?: string | null;
      cancellationReason?: string | null;
      pendingApprovalId?: string | null;
      partialCompletion?: boolean;
    }
  ): void {
    const nowIso = new Date().toISOString();
    task.status = nextStatus;
    task.updatedAt = nowIso;
    if (nextStatus === 'QUEUED') {
      task.queueEnqueuedAt = nowIso;
    }
    if (nextStatus === 'RUNNING' && !task.startedAt) {
      task.startedAt = nowIso;
    }
    if (details?.errorCode !== undefined) {
      task.errorCode = details.errorCode;
    }
    if (details?.errorMessage !== undefined) {
      task.errorMessage = details.errorMessage;
    }
    if (details?.cancellationReason !== undefined) {
      task.cancellationReason = details.cancellationReason;
    }
    if (details?.pendingApprovalId !== undefined) {
      task.pendingApprovalId = details.pendingApprovalId;
    }
    if (details?.partialCompletion !== undefined) {
      task.partialCompletion = details.partialCompletion;
    }
    if (isTerminalTaskStatus(nextStatus)) {
      task.completedAt = nowIso;
      if (task.startedAt) {
        task.durationMs = Math.max(
          0,
          Date.parse(nowIso) - Date.parse(task.startedAt)
        );
      } else {
        task.durationMs = 0;
      }
    }
  },

  cancelTask(
    store: TrustFabricStore,
    taskId: string,
    reason: string
  ):
    | { ok: true; task: AgentRuntimeTaskRecord; cancelledSubtaskIds: string[] }
    | { ok: false; statusCode: number; error: string } {
    const task = this.getTask(store, taskId);
    if (!task) {
      return {
        ok: false,
        statusCode: 404,
        error: `Agent runtime task '${taskId}' not found.`,
      };
    }
    if (isTerminalTaskStatus(task.status)) {
      return {
        ok: false,
        statusCode: 409,
        error: `Task '${taskId}' is already in terminal state '${task.status}' and cannot be cancelled.`,
      };
    }

    // Remove from pending queue if queued
    const queueIdx = store.agentQueuedTaskIds.indexOf(taskId);
    if (queueIdx !== -1) {
      store.agentQueuedTaskIds.splice(queueIdx, 1);
    }

    const controller = this.getAbortController(store, taskId);
    if (controller && !controller.signal.aborted) {
      controller.abort(new Error(`TASK_CANCELLED: ${reason}`));
    }

    const cancelledSubtaskIds: string[] = [];

    // Also cancel any active/queued child subtasks
    for (const subId of task.subtaskIds) {
      const subQueueIdx = store.agentQueuedTaskIds.indexOf(subId);
      if (subQueueIdx !== -1) {
        store.agentQueuedTaskIds.splice(subQueueIdx, 1);
      }
      const subCtrl = this.getAbortController(store, subId);
      if (subCtrl && !subCtrl.signal.aborted) {
        subCtrl.abort(new Error(`PARENT_TASK_CANCELLED: ${reason}`));
      }
      const subTask = this.getTask(store, subId);
      if (subTask && !isTerminalTaskStatus(subTask.status)) {
        this.transitionStatus(subTask, 'CANCELLED', {
          errorCode: 'TASK_CANCELLED',
          errorMessage: `Cancelled because parent task '${taskId}' was cancelled: ${reason}`,
          cancellationReason: reason,
        });
        this.releaseExecutionSlot(store, subId);
        cancelledSubtaskIds.push(subId);
      }
    }

    this.transitionStatus(task, 'CANCELLED', {
      errorCode: 'TASK_CANCELLED',
      errorMessage: `Task cancelled by operator: ${reason}`,
      cancellationReason: reason,
    });
    this.releaseExecutionSlot(store, taskId);

    return { ok: true, task, cancelledSubtaskIds };
  },
};
