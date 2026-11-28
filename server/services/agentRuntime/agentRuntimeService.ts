import { redactSecrets } from '../../security/secretsSanitizer.ts';
import { hasPermission, type EnterpriseRole } from '../../security/rbac.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { AgentMessageEnvelope } from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import {
  AgentExecutionEngine,
  resolveAgentRuntimeProvider,
} from './agentExecutionEngine.ts';
import { AgentOrchestrator } from './agentOrchestrator.ts';
import {
  AgentPromptRegistry,
  isRuntimeAgentId,
} from './agentPromptRegistry.ts';
import {
  AgentRealtimeEventBus,
  type RealtimeViewerIdentity,
} from './agentRealtimeEventBus.ts';
import {
  AgentSecureMessagingBridge,
  type SecureAgentMessageDispatchResult,
} from './agentSecureMessagingBridge.ts';
import {
  AgentTaskQueue,
  type QueuedTaskExecutionDescriptor,
} from './agentTaskQueue.ts';
import { AgentTaskRegistry, isTerminalTaskStatus } from './agentTaskRegistry.ts';
import { AutonomousAgentScheduler } from './autonomousAgentScheduler.ts';
import type {
  AgentPresenceRecord,
  AgentRealtimeEvent,
  AgentRuntimeActorContext,
  AgentRuntimeErrorCode,
  AgentRuntimeId,
  AgentRuntimeMessageRecord,
  AgentRuntimeStatusSnapshot,
  AgentRuntimeTaskRecord,
  AgentTaskStatus,
  CreateAgentTaskInput,
  TaskQueueSnapshot,
} from './agentRuntimeTypes.ts';

export class AgentRuntimeValidationError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(message: string, statusCode = 400, code = 'VALIDATION_ERROR') {
    super(message);
    this.name = 'AgentRuntimeValidationError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

const NON_RETRYABLE_SECURITY_ERROR_CODES: ReadonlySet<AgentRuntimeErrorCode> = new Set([
  'PROMPT_INJECTION_BLOCKED',
  'DLP_OUTPUT_BLOCKED',
  'TOOL_DENIED',
  'TOOL_APPROVAL_REQUIRED',
  'AGENT_SUSPENDED_OR_INACTIVE',
  'CREDENTIAL_REVOKED_OR_INVALID',
  'UNAUTHORIZED_AGENT_ACCESS',
  'UNAUTHORIZED_AGENT_ASSIGNMENT',
  'SECURITY_POLICY_BLOCKED',
  'INVALID_MODEL',
  'UNAVAILABLE_NO_API_KEY',
  'TASK_CANCELLED',
]);

async function executeTaskByIdFromQueue(
  store: TrustFabricStore,
  taskId: string,
  descriptor: QueuedTaskExecutionDescriptor
): Promise<AgentRuntimeTaskRecord> {
  return AgentRuntimeService.startTask(store, taskId, descriptor.actorContext, {
    rawContext: descriptor.rawContext,
    timeoutMs: descriptor.timeoutMs,
    approvalId: descriptor.approvalId,
    allowCoordinatorDelegation: descriptor.allowCoordinatorDelegation,
  });
}

export const AgentRuntimeService = {
  ensureInitialized(store: TrustFabricStore): void {
    AgentPromptRegistry.ensureRuntimeAgentsRegistered(store);
    if (store.agentPresenceStates.size === 0) {
      AgentRealtimeEventBus.syncAllRuntimeAgentsPresence(store, false);
    }
  },

  listAgents(store: TrustFabricStore): AgentRuntimeStatusSnapshot[] {
    this.ensureInitialized(store);
    return AgentPromptRegistry.listDefinitions().map(
      (def) => this.getAgentStatus(store, def.agentId)!
    );
  },

  getAgentStatus(
    store: TrustFabricStore,
    agentId: string
  ): AgentRuntimeStatusSnapshot | null {
    this.ensureInitialized(store);
    const def = AgentPromptRegistry.getDefinition(agentId);
    if (!def) return null;

    const presence = AgentRealtimeEventBus.syncAgentPresence(store, def.agentId, {
      emitTransition: false,
    });
    const dzAgent = IdentityService.getAgent(store, def.agentId);
    const nowMs = Date.now();
    const activeCred = store.credentials.some(
      (c) =>
        c.agent_id === def.agentId &&
        c.is_active &&
        c.revoked_at === null &&
        Date.parse(c.expires_at) > nowMs
    );
    const activeKey =
      store.agentCryptoKeys.find(
        (k) => k.agent_id === def.agentId && k.status === 'ACTIVE'
      ) ?? null;

    const provider = resolveAgentRuntimeProvider(def.defaultModel);
    const agentTasks = store.agentRuntimeTasks.filter(
      (t) => t.agentId === def.agentId
    );
    const activeTasksCount = agentTasks.filter(
      (t) =>
        t.status === 'RUNNING' ||
        t.status === 'WAITING_FOR_TOOL' ||
        t.status === 'WAITING_FOR_APPROVAL'
    ).length;
    const completedTasksCount = agentTasks.filter(
      (t) => t.status === 'COMPLETED'
    ).length;
    const failedTasksCount = agentTasks.filter(
      (t) =>
        t.status === 'FAILED' ||
        t.status === 'TIMED_OUT' ||
        t.status === 'CANCELLED'
    ).length;
    const latestTask = agentTasks[0] ?? null;

    return {
      agentId: def.agentId,
      name: def.name,
      role: def.role,
      specialty: def.specialty,
      description: def.description,
      isCoordinator: def.isCoordinator,
      delegateZeroRegistered: Boolean(dzAgent),
      delegateZeroStatus: dzAgent?.status ?? 'UNREGISTERED',
      activeCredentialPresent: activeCred && store.agentRuntimeSecrets.has(def.agentId),
      ed25519KeyActive: Boolean(activeKey),
      ed25519KeyFingerprint: activeKey?.public_key_fingerprint ?? null,
      model: provider.modelUsed,
      providerReadiness: provider.readiness,
      executionMode: provider.executionMode,
      allowedToolIds: [...def.allowedToolIds],
      allowedTaskCategories: [...def.allowedTaskCategories],
      dataAccessRestrictions: [...def.dataAccessRestrictions],
      prohibitedActions: [...def.prohibitedActions],
      limits: { ...def.limits },
      activeTasksCount,
      completedTasksCount,
      failedTasksCount,
      lastTaskId: latestTask?.taskId ?? null,
      lastTaskStatus: latestTask?.status ?? null,
      lastTaskAt: latestTask?.updatedAt ?? null,
      presenceStatus: presence.status,
      currentActivitySummary: presence.currentActivitySummary,
      lastHeartbeatAt: presence.lastHeartbeatAt,
      persistenceScope: 'PROCESS_LOCAL_RAM',
    };
  },

  async createTask(
    store: TrustFabricStore,
    input: CreateAgentTaskInput,
    actorContext: AgentRuntimeActorContext
  ): Promise<AgentRuntimeTaskRecord> {
    this.ensureInitialized(store);

    if (!isRuntimeAgentId(input.agentId)) {
      throw new AgentRuntimeValidationError(
        `Agent '${input.agentId}' is not a registered Phase A/B runtime agent.`,
        404,
        'AGENT_NOT_FOUND'
      );
    }

    const def = AgentPromptRegistry.getDefinition(input.agentId)!;
    const objective = input.objective.trim();
    if (objective.length < 4 || objective.length > 4000) {
      throw new AgentRuntimeValidationError(
        'Task objective must be between 4 and 4000 characters.',
        422,
        'INVALID_OBJECTIVE'
      );
    }

    // Duplicate protection 1: explicit idempotency key
    if (input.idempotencyKey && input.idempotencyKey.trim().length > 0) {
      const existingByKey = AgentTaskRegistry.findTaskByIdempotencyKey(store, {
        ownerActorKey: actorContext.actorKey,
        idempotencyKey: input.idempotencyKey,
      });
      if (existingByKey) {
        throw new AgentRuntimeValidationError(
          `Duplicate task rejected: idempotency key '${input.idempotencyKey.trim()}' already registered for task '${existingByKey.taskId}' (status=${existingByKey.status}).`,
          409,
          'DUPLICATE_TASK_REJECTED'
        );
      }
    }

    // Duplicate protection 2: prevent identical active/queued task spam for same agent & owner
    const activeDuplicate = AgentTaskRegistry.findActiveDuplicateTask(store, {
      agentId: def.agentId,
      objective,
      parentTaskId: input.parentTaskId ?? null,
      ownerActorKey: actorContext.actorKey,
    });
    if (activeDuplicate) {
      throw new AgentRuntimeValidationError(
        `Duplicate active task rejected: identical non-terminal task '${activeDuplicate.taskId}' is already '${activeDuplicate.status}' for agent '${def.agentId}'.`,
        409,
        'DUPLICATE_TASK_REJECTED'
      );
    }

    const taskCategory = (
      input.taskCategory?.trim() || def.allowedTaskCategories[0]
    ).toUpperCase();

    const provider = resolveAgentRuntimeProvider(input.model ?? def.defaultModel);
    const maxSteps = Math.min(
      Math.max(input.maxSteps ?? def.limits.maxSteps, 1),
      def.limits.maxSteps
    );

    const sanitizedContextPreview =
      input.context && Object.keys(input.context).length > 0
        ? redactSecrets(JSON.stringify(input.context)).slice(0, 300)
        : null;

    const task = AgentTaskRegistry.createTask(store, {
      definition: def,
      objective,
      taskCategory,
      sanitizedContextPreview,
      actorContext,
      modelRequested: provider.modelRequested,
      modelUsed: provider.modelUsed,
      executionMode: provider.executionMode,
      providerReadiness: provider.readiness,
      maxSteps,
      parentTaskId: input.parentTaskId ?? null,
      rootTaskId: input.rootTaskId ?? null,
      correlationId: input.correlationId ?? null,
      depth: input.depth ?? 0,
      initialStatus: input.enqueueAsync ? 'PENDING' : 'QUEUED',
      maxRetries: input.maxRetries ?? 0,
      idempotencyKey: input.idempotencyKey ?? null,
    });

    AgentRealtimeEventBus.emit(store, {
      eventType: 'task.created',
      taskId: task.taskId,
      rootTaskId: task.rootTaskId,
      agentId: task.agentId,
      correlationId: task.correlationId,
      ownerActorKey: task.requestedByActorKey,
      payload: {
        status: task.status,
        agentName: task.agentName,
        agentRole: task.agentRole,
        taskCategory: task.taskCategory,
        modelRequested: task.modelRequested,
        providerReadiness: task.providerReadiness,
        enqueueAsync: Boolean(input.enqueueAsync),
        maxRetries: task.maxRetries,
      },
    });

    if (store.auditRecordingAvailable) {
      AuditService.recordAuditEvent(store, {
        request_id: task.taskId,
        event_type: 'AGENT_RUNTIME_TASK_QUEUED',
        agent_id: task.agentId,
        agent_name: task.agentName,
        resource_name: 'AGENT_RUNTIME_TASK',
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'PHASE-B-AGENT-RUNTIME',
        summary: `Created task ${task.taskId} for ${task.agentId} by ${actorContext.actor}.`,
        payload: {
          task_id: task.taskId,
          correlation_id: task.correlationId,
          task_category: task.taskCategory,
          model_requested: task.modelRequested,
          provider_readiness: task.providerReadiness,
          enqueue_async: Boolean(input.enqueueAsync),
        },
      });
    }

    if (input.enqueueAsync) {
      const enqueueRes = AgentTaskQueue.enqueueTask(
        store,
        task,
        {
          actorContext,
          rawContext: input.context ?? null,
          timeoutMs: input.timeoutMs,
          approvalId: input.approvalId ?? null,
          allowCoordinatorDelegation: input.allowCoordinatorDelegation,
        },
        executeTaskByIdFromQueue
      );
      if (!enqueueRes.ok) {
        AgentTaskRegistry.transitionStatus(task, 'FAILED', {
          errorCode: 'CONCURRENCY_LIMIT_EXCEEDED',
          errorMessage: enqueueRes.reason,
        });
        throw new AgentRuntimeValidationError(
          enqueueRes.reason,
          429,
          'CONCURRENCY_LIMIT_EXCEEDED'
        );
      }
      return task;
    }

    if (input.autoStart) {
      return this.startTask(store, task.taskId, actorContext, {
        rawContext: input.context,
        timeoutMs: input.timeoutMs,
        approvalId: input.approvalId,
        allowCoordinatorDelegation: input.allowCoordinatorDelegation,
      });
    }

    AgentRealtimeEventBus.emit(store, {
      eventType: 'task.queued',
      taskId: task.taskId,
      rootTaskId: task.rootTaskId,
      agentId: task.agentId,
      correlationId: task.correlationId,
      ownerActorKey: task.requestedByActorKey,
      payload: {
        status: task.status,
        manualStartRequired: true,
      },
    });

    return task;
  },

  async startTask(
    store: TrustFabricStore,
    taskId: string,
    actorContext: AgentRuntimeActorContext,
    options?: {
      rawContext?: Record<string, unknown> | null;
      timeoutMs?: number;
      approvalId?: string | null;
      allowCoordinatorDelegation?: boolean;
    }
  ): Promise<AgentRuntimeTaskRecord> {
    this.ensureInitialized(store);

    const task = AgentTaskRegistry.getTask(store, taskId);
    if (!task) {
      throw new AgentRuntimeValidationError(
        `Agent runtime task '${taskId}' not found.`,
        404,
        'TASK_NOT_FOUND'
      );
    }

    if (!AgentTaskRegistry.canOperatorAccessTask(actorContext, task)) {
      throw new AgentRuntimeValidationError(
        `Operator '${actorContext.actor}' is not authorized to start task '${taskId}'.`,
        403,
        'UNAUTHORIZED_TASK_ACCESS'
      );
    }

    if (task.status === 'RUNNING' || task.status === 'WAITING_FOR_TOOL') {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' is already active (status=${task.status}).`,
        409,
        'TASK_ALREADY_RUNNING'
      );
    }

    if (isTerminalTaskStatus(task.status)) {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' has already reached terminal state '${task.status}' and cannot be restarted.`,
        409,
        'TASK_TERMINAL'
      );
    }

    // Resume from WAITING_FOR_APPROVAL only when operator supplies an approvalId
    if (task.status === 'WAITING_FOR_APPROVAL' && !options?.approvalId) {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' is waiting for human approval (${task.pendingApprovalId ?? 'pending'}). Supply an approved approval_id to resume.`,
        409,
        'APPROVAL_REQUIRED'
      );
    }

    AgentTaskQueue.removeFromQueue(store, taskId);

    const def = AgentPromptRegistry.getDefinition(task.agentId);
    if (!def) {
      throw new AgentRuntimeValidationError(
        `Agent '${task.agentId}' definition not found.`,
        404,
        'AGENT_NOT_FOUND'
      );
    }

    if (def.isCoordinator && options?.allowCoordinatorDelegation !== false) {
      return AgentOrchestrator.executeCoordinatorTask(store, task, actorContext, {
        rawContext: options?.rawContext,
        timeoutMs: options?.timeoutMs,
        approvalId: options?.approvalId,
      });
    }

    return AgentExecutionEngine.executeSingleAgentTask(store, task, actorContext, {
      rawContext: options?.rawContext,
      timeoutMs: options?.timeoutMs,
      approvalId: options?.approvalId,
    });
  },

  async retryTask(
    store: TrustFabricStore,
    taskId: string,
    actorContext: AgentRuntimeActorContext,
    options?: {
      rawContext?: Record<string, unknown> | null;
      timeoutMs?: number;
      enqueueAsync?: boolean;
    }
  ): Promise<AgentRuntimeTaskRecord> {
    this.ensureInitialized(store);

    const task = AgentTaskRegistry.getTask(store, taskId);
    if (!task) {
      throw new AgentRuntimeValidationError(
        `Agent runtime task '${taskId}' not found.`,
        404,
        'TASK_NOT_FOUND'
      );
    }

    if (!AgentTaskRegistry.canOperatorAccessTask(actorContext, task)) {
      throw new AgentRuntimeValidationError(
        `Operator '${actorContext.actor}' is not authorized to retry task '${taskId}'.`,
        403,
        'UNAUTHORIZED_TASK_ACCESS'
      );
    }

    if (task.status !== 'FAILED' && task.status !== 'TIMED_OUT') {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' is in status '${task.status}'; only FAILED or TIMED_OUT tasks can be retried.`,
        409,
        'TASK_NOT_RETRYABLE'
      );
    }

    if (task.errorCode && NON_RETRYABLE_SECURITY_ERROR_CODES.has(task.errorCode)) {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' failed due to non-retryable security/policy error '${task.errorCode}' and cannot be retried.`,
        409,
        'NON_RETRYABLE_SECURITY_FAILURE'
      );
    }

    const effectiveCap = Math.max(task.maxRetries, 2);
    if (task.retryCount >= effectiveCap) {
      throw new AgentRuntimeValidationError(
        `Task '${taskId}' has reached maximum retry limit (${effectiveCap}).`,
        409,
        'RETRY_LIMIT_EXCEEDED'
      );
    }

    task.retryCount += 1;
    task.completedAt = null;
    task.durationMs = null;
    AgentTaskRegistry.transitionStatus(task, 'QUEUED', {
      errorCode: null,
      errorMessage: null,
    });

    if (options?.enqueueAsync) {
      const enq = AgentTaskQueue.enqueueTask(
        store,
        task,
        {
          actorContext,
          rawContext: options.rawContext ?? null,
          timeoutMs: options.timeoutMs,
        },
        executeTaskByIdFromQueue
      );
      if (!enq.ok) {
        throw new AgentRuntimeValidationError(
          enq.reason,
          429,
          'CONCURRENCY_LIMIT_EXCEEDED'
        );
      }
      return task;
    }

    return this.startTask(store, taskId, actorContext, {
      rawContext: options?.rawContext,
      timeoutMs: options?.timeoutMs,
    });
  },

  cancelTask(
    store: TrustFabricStore,
    taskId: string,
    reason: string,
    actorContext: AgentRuntimeActorContext
  ): { ok: true; task: AgentRuntimeTaskRecord } | { ok: false; statusCode: number; error: string } {
    this.ensureInitialized(store);
    const existing = AgentTaskRegistry.getTask(store, taskId);
    if (!existing) {
      return {
        ok: false,
        statusCode: 404,
        error: `Agent runtime task '${taskId}' not found.`,
      };
    }

    if (!AgentTaskRegistry.canOperatorAccessTask(actorContext, existing)) {
      return {
        ok: false,
        statusCode: 403,
        error: `Operator '${actorContext.actor}' is not authorized to cancel task '${taskId}'.`,
      };
    }

    AgentTaskQueue.removeFromQueue(store, taskId);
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
          status: 'CANCELLED',
          reason: redactSecrets(reason),
          cancelledBy: actorContext.actor,
          cancelledSubtaskIds: res.cancelledSubtaskIds,
        },
      });
      AgentRealtimeEventBus.syncAgentPresence(store, res.task.agentId, {
        emitTransition: true,
        reason: `Task ${taskId} cancelled`,
      });

      for (const subId of res.cancelledSubtaskIds) {
        const subTask = AgentTaskRegistry.getTask(store, subId);
        if (subTask) {
          AgentRealtimeEventBus.emit(store, {
            eventType: 'task.cancelled',
            taskId: subTask.taskId,
            rootTaskId: subTask.rootTaskId,
            agentId: subTask.agentId,
            correlationId: subTask.correlationId,
            ownerActorKey: subTask.requestedByActorKey,
            payload: {
              status: 'CANCELLED',
              reason: `Parent task '${taskId}' cancelled: ${redactSecrets(reason)}`,
              parentTaskId: taskId,
            },
          });
          AgentRealtimeEventBus.syncAgentPresence(store, subTask.agentId, {
            emitTransition: true,
            reason: `Parent task ${taskId} cancelled`,
          });
        }
      }

      if (store.auditRecordingAvailable) {
        AuditService.recordAuditEvent(store, {
          request_id: taskId,
          event_type: 'AGENT_RUNTIME_TASK_CANCELLED',
          agent_id: res.task.agentId,
          agent_name: res.task.agentName,
          resource_name: 'AGENT_RUNTIME_TASK',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'PHASE-B-AGENT-RUNTIME',
          summary: `Task ${taskId} cancelled by ${actorContext.actor}: ${redactSecrets(reason)}`,
          payload: {
            task_id: taskId,
            cancelled_by: actorContext.actor,
            cancelled_subtasks: res.cancelledSubtaskIds.length,
          },
        });
      }

      queueMicrotask(() => {
        AgentTaskQueue.drainQueue(store);
      });
    }
    return res.ok ? { ok: true, task: res.task } : res;
  },

  listTasks(
    store: TrustFabricStore,
    filters?: {
      agentId?: string;
      status?: AgentTaskStatus;
      parentTaskId?: string;
      ownerActorKey?: string;
      limit?: number;
    }
  ): AgentRuntimeTaskRecord[] {
    this.ensureInitialized(store);
    return AgentTaskRegistry.listTasks(store, filters);
  },

  listTasksForViewer(
    store: TrustFabricStore,
    viewer: RealtimeViewerIdentity,
    filters?: {
      agentId?: string;
      status?: AgentTaskStatus;
      parentTaskId?: string;
      limit?: number;
    }
  ): AgentRuntimeTaskRecord[] {
    this.ensureInitialized(store);
    const isAdmin = hasPermission(viewer.rbacRole, 'agent_runtime:admin');
    return AgentTaskRegistry.listTasks(store, {
      ...filters,
      ownerActorKey: isAdmin ? undefined : viewer.actorKey,
      includeAutonomousSystem: true,
    });
  },

  getTask(store: TrustFabricStore, taskId: string): AgentRuntimeTaskRecord | null {
    this.ensureInitialized(store);
    return AgentTaskRegistry.getTask(store, taskId);
  },

  getTaskForViewer(
    store: TrustFabricStore,
    taskId: string,
    viewer: RealtimeViewerIdentity
  ): { ok: true; task: AgentRuntimeTaskRecord } | { ok: false; statusCode: 403 | 404; error: string } {
    this.ensureInitialized(store);
    const task = AgentTaskRegistry.getTask(store, taskId);
    if (!task) {
      return {
        ok: false,
        statusCode: 404,
        error: `Agent runtime task '${taskId}' not found.`,
      };
    }
    if (
      !AgentTaskRegistry.canOperatorAccessTask(
        { actorKey: viewer.actorKey, actorRole: viewer.rbacRole },
        task
      )
    ) {
      return {
        ok: false,
        statusCode: 403,
        error: `Access denied: task '${taskId}' belongs to another operator.`,
      };
    }
    return { ok: true, task };
  },

  listEventsForViewer(
    store: TrustFabricStore,
    viewer: RealtimeViewerIdentity,
    filters?: {
      taskId?: string | null;
      agentId?: string | null;
      sinceSequence?: number;
      limit?: number;
    }
  ): Array<Omit<AgentRealtimeEvent, 'ownerActorKey'>> {
    this.ensureInitialized(store);
    return AgentRealtimeEventBus.listEventsForViewer(store, viewer, filters);
  },

  listMessagesForViewer(
    store: TrustFabricStore,
    viewer: RealtimeViewerIdentity,
    filters?: {
      taskId?: string | null;
      agentId?: string | null;
      limit?: number;
    }
  ): Array<Omit<AgentRuntimeMessageRecord, 'ownerActorKey'>> {
    this.ensureInitialized(store);
    return AgentSecureMessagingBridge.listMessagesForViewer(store, viewer, filters);
  },

  async verifyAndRouteEnvelope(
    store: TrustFabricStore,
    envelope: AgentMessageEnvelope,
    actorContext: AgentRuntimeActorContext,
    options?: { taskId?: string | null; rootTaskId?: string | null; isSyntheticDemo?: boolean }
  ): Promise<SecureAgentMessageDispatchResult> {
    this.ensureInitialized(store);
    return AgentSecureMessagingBridge.verifyAndRouteEnvelope(store, {
      envelope,
      taskId: options?.taskId ?? null,
      rootTaskId: options?.rootTaskId ?? null,
      requestedByActor: actorContext.actor,
      requestedByRole: actorContext.actorRole,
      ownerActorKey: actorContext.actorKey,
      isSyntheticDemo: options?.isSyntheticDemo,
    });
  },

  getQueueSnapshot(store: TrustFabricStore): TaskQueueSnapshot {
    this.ensureInitialized(store);
    return AgentTaskQueue.getQueueSnapshot(store);
  },

  disconnectAgent(
    store: TrustFabricStore,
    agentId: AgentRuntimeId,
    reason: string
  ): AgentPresenceRecord {
    this.ensureInitialized(store);
    return AgentRealtimeEventBus.markAgentDisconnected(store, agentId, reason);
  },

  reconnectAgent(
    store: TrustFabricStore,
    agentId: AgentRuntimeId,
    reason?: string
  ): AgentPresenceRecord {
    this.ensureInitialized(store);
    return AgentRealtimeEventBus.markAgentReconnected(store, agentId, reason);
  },

  shutdownRuntime(store: TrustFabricStore, reason?: string): void {
    AutonomousAgentScheduler.shutdown(store);
    AgentTaskQueue.shutdownAll(store, reason);
  },
};

export type { EnterpriseRole };
