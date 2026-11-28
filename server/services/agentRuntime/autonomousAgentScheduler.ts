import { ROLE_PERMISSIONS } from '../../security/rbac.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import type { TrustFabricStore } from '../../store.ts';
import { IdentityService } from '../identityService.ts';
import {
  redactAgentRuntimeText,
  resolveAgentRuntimeProvider,
} from './agentExecutionEngine.ts';
import { AgentRealtimeEventBus } from './agentRealtimeEventBus.ts';
import { AgentRuntimeService, AgentRuntimeValidationError } from './agentRuntimeService.ts';
import { isTerminalTaskStatus } from './agentTaskRegistry.ts';
import type {
  AgentExecutionMode,
  AgentProviderReadinessStatus,
  AgentRuntimeActorContext,
  AgentRuntimeId,
  AgentRuntimeTaskRecord,
} from './agentRuntimeTypes.ts';

export const AUTONOMOUS_ACTOR_KEY = 'system:autonomous-operations';
export const AUTONOMOUS_ACTOR_LABEL = 'autonomous-runtime-scheduler';

const DEFAULT_INTERVAL_MS = 45_000;
const MIN_INTERVAL_MS = 15_000;
const MAX_INTERVAL_MS = 600_000;
const INITIAL_STARTUP_DELAY_MS = 1_500;

export interface RoutineTaskScenario {
  agentId: AgentRuntimeId;
  taskCategory: string;
  label: string;
  objective: string;
}

export const ROUTINE_AGENT_TASK_CATALOG: readonly RoutineTaskScenario[] = Object.freeze([
  {
    agentId: 'AGT-OPS-001',
    taskCategory: 'OPERATIONS_HEALTH',
    label: 'Platform Health Check',
    objective:
      'Perform a routine platform health check using READ_SYNTHETIC_SYSTEM_HEALTH and summarize current queue load and operational readiness.',
  },
  {
    agentId: 'AGT-RES-001',
    taskCategory: 'RESEARCH_ANALYSIS',
    label: 'Research Policy Digest',
    objective:
      'Review authorized operational knowledge using READ_SYNTHETIC_RESEARCH_CORPUS and provide a brief summary of active guidelines.',
  },
  {
    agentId: 'AGT-FIN-001',
    taskCategory: 'FINANCIAL_SUMMARY',
    label: 'Ledger Balance Review',
    objective:
      'Inspect authorized synthetic ledger entries using READ_SYNTHETIC_FINANCE_RECORDS and summarize recent activity and threshold checks.',
  },
  {
    agentId: 'AGT-SEC-001',
    taskCategory: 'SECURITY_INVESTIGATION',
    label: 'Routine Posture Sweep',
    objective:
      'Inspect recent security events using READ_SYNTHETIC_SECURITY_EVENTS and report current defensive posture and recommendations.',
  },
  {
    agentId: 'AGT-COORD-001',
    taskCategory: 'MULTI_AGENT_COORDINATION',
    label: 'Coordinated Status Briefing',
    objective:
      'Coordinate a brief routine status check across operational health and research guidance and synthesize a concise executive summary.',
  },
]);

export interface AutonomousSchedulerSnapshot {
  enabled: boolean;
  running: boolean;
  intervalMs: number;
  providerReadiness: AgentProviderReadinessStatus;
  providerExecutionMode: AgentExecutionMode;
  activeTaskId: string | null;
  lastRunAt: string | null;
  nextScheduledAt: string | null;
  totalDispatched: number;
  totalCompleted: number;
  totalFailed: number;
  lastError: string | null;
  currentScenarioLabel: string | null;
  recentTaskIds: string[];
  persistenceScope: 'PROCESS_LOCAL_RAM';
}

interface AutonomousSchedulerState {
  enabled: boolean;
  intervalMs: number;
  cursor: number;
  startupTimer: ReturnType<typeof setTimeout> | null;
  intervalTimer: ReturnType<typeof setInterval> | null;
  activeTaskId: string | null;
  lastRunAt: string | null;
  nextScheduledAt: string | null;
  totalDispatched: number;
  totalCompleted: number;
  totalFailed: number;
  lastError: string | null;
  currentScenarioLabel: string | null;
  recentTaskIds: string[];
  trackedTaskIds: Set<string>;
  completedCountedIds: Set<string>;
  unsubscribeBus: (() => void) | null;
  dispatchInFlight: boolean;
  shuttingDown: boolean;
}

const schedulerStateByStore = new WeakMap<TrustFabricStore, AutonomousSchedulerState>();

function buildAutonomousActorContext(): AgentRuntimeActorContext {
  return {
    actor: AUTONOMOUS_ACTOR_LABEL,
    actorKey: AUTONOMOUS_ACTOR_KEY,
    actorRole: 'SECURITY_ADMIN',
    tenantId: 'default-tenant',
    firebaseIdToken: null,
    permissions: Array.from(ROLE_PERMISSIONS.SECURITY_ADMIN),
  };
}

function clampIntervalMs(raw?: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    return DEFAULT_INTERVAL_MS;
  }
  return Math.min(Math.max(Math.trunc(raw), MIN_INTERVAL_MS), MAX_INTERVAL_MS);
}

function isTerminalProviderFailure(task: AgentRuntimeTaskRecord): boolean {
  if (
    task.errorCode === 'UNAVAILABLE_NO_API_KEY' ||
    task.errorCode === 'INVALID_MODEL'
  ) {
    return true;
  }
  const msg = (task.errorMessage || '').toLowerCase();
  if (
    msg.includes('api key') ||
    msg.includes('permission_denied') ||
    msg.includes('unauthorized') ||
    msg.includes('quota') ||
    msg.includes('billing')
  ) {
    return true;
  }
  return false;
}

function getOrCreateState(store: TrustFabricStore): AutonomousSchedulerState {
  let state = schedulerStateByStore.get(store);
  if (!state) {
    state = {
      enabled: false,
      intervalMs: DEFAULT_INTERVAL_MS,
      cursor: 0,
      startupTimer: null,
      intervalTimer: null,
      activeTaskId: null,
      lastRunAt: null,
      nextScheduledAt: null,
      totalDispatched: 0,
      totalCompleted: 0,
      totalFailed: 0,
      lastError: null,
      currentScenarioLabel: null,
      recentTaskIds: [],
      trackedTaskIds: new Set<string>(),
      completedCountedIds: new Set<string>(),
      unsubscribeBus: null,
      dispatchInFlight: false,
      shuttingDown: false,
    };

    state.unsubscribeBus = AgentRealtimeEventBus.subscribe(store, (event) => {
      if (!state || !event.taskId || !state.trackedTaskIds.has(event.taskId)) {
        return;
      }
      if (
        event.eventType === 'task.completed' ||
        event.eventType === 'task.failed' ||
        event.eventType === 'task.cancelled'
      ) {
        if (!state.completedCountedIds.has(event.taskId)) {
          state.completedCountedIds.add(event.taskId);
          if (event.eventType === 'task.completed') {
            state.totalCompleted += 1;
            state.lastError = null;
          } else {
            state.totalFailed += 1;
            const task = AgentRuntimeService.getTask(store, event.taskId);
            if (task) {
              const cleanedErr = task.errorMessage
                ? redactAgentRuntimeText(task.errorMessage)
                : `Task ${task.taskId} ended with status ${task.status}.`;
              state.lastError = cleanedErr;
              if (isTerminalProviderFailure(task)) {
                AutonomousAgentScheduler.pause(
                  store,
                  `Auto-work paused after provider failure: ${cleanedErr}`
                );
              }
            }
          }
        }
        if (state.activeTaskId === event.taskId) {
          state.activeTaskId = null;
        }
      }
    });

    schedulerStateByStore.set(store, state);
  }
  return state;
}

function clearTimers(state: AutonomousSchedulerState): void {
  if (state.startupTimer !== null) {
    clearTimeout(state.startupTimer);
    state.startupTimer = null;
  }
  if (state.intervalTimer !== null) {
    clearInterval(state.intervalTimer);
    state.intervalTimer = null;
  }
  state.nextScheduledAt = null;
}

function pickScenarioForRun(
  store: TrustFabricStore,
  state: AutonomousSchedulerState,
  requestedAgentId?: AgentRuntimeId
): RoutineTaskScenario | null {
  if (requestedAgentId) {
    const specific = ROUTINE_AGENT_TASK_CATALOG.find(
      (s) => s.agentId === requestedAgentId
    );
    if (!specific) return null;
    const dz = IdentityService.getAgent(store, specific.agentId);
    const presence = store.agentPresenceStates.get(specific.agentId);
    if (dz && dz.status === 'ACTIVE' && presence?.status !== 'OFFLINE') {
      return specific;
    }
    return null;
  }

  const total = ROUTINE_AGENT_TASK_CATALOG.length;
  for (let offset = 0; offset < total; offset += 1) {
    const idx = (state.cursor + offset) % total;
    const candidate = ROUTINE_AGENT_TASK_CATALOG[idx];
    const dz = IdentityService.getAgent(store, candidate.agentId);
    const presence = store.agentPresenceStates.get(candidate.agentId);
    const hasActiveTask = store.agentRuntimeTasks.some(
      (t) => t.agentId === candidate.agentId && !isTerminalTaskStatus(t.status)
    );
    if (
      (!dz || dz.status === 'ACTIVE') &&
      presence?.status !== 'OFFLINE' &&
      !hasActiveTask
    ) {
      state.cursor = (idx + 1) % total;
      return candidate;
    }
  }
  return null;
}

export const AutonomousAgentScheduler = {
  getStatus(store: TrustFabricStore): AutonomousSchedulerSnapshot {
    AgentRuntimeService.ensureInitialized(store);
    const state = getOrCreateState(store);
    const provider = resolveAgentRuntimeProvider();

    let activeTaskId = state.activeTaskId;
    if (activeTaskId) {
      const task = AgentRuntimeService.getTask(store, activeTaskId);
      if (!task || isTerminalTaskStatus(task.status)) {
        activeTaskId = null;
        state.activeTaskId = null;
      }
    }

    const queue = AgentRuntimeService.getQueueSnapshot(store);
    const running = Boolean(activeTaskId) || queue.runningCount > 0 || queue.waitingCount > 0;

    return {
      enabled: state.enabled,
      running,
      intervalMs: state.intervalMs,
      providerReadiness: provider.readiness,
      providerExecutionMode: provider.executionMode,
      activeTaskId,
      lastRunAt: state.lastRunAt,
      nextScheduledAt: state.enabled ? state.nextScheduledAt : null,
      totalDispatched: state.totalDispatched,
      totalCompleted: state.totalCompleted,
      totalFailed: state.totalFailed,
      lastError: state.lastError ? redactSecrets(state.lastError) : null,
      currentScenarioLabel: state.currentScenarioLabel,
      recentTaskIds: [...state.recentTaskIds],
      persistenceScope: 'PROCESS_LOCAL_RAM',
    };
  },

  start(
    store: TrustFabricStore,
    options?: { intervalMs?: number; initialDelayMs?: number; allowTestMode?: boolean }
  ): AutonomousSchedulerSnapshot {
    AgentRuntimeService.ensureInitialized(store);
    const state = getOrCreateState(store);
    if (state.shuttingDown) {
      return this.getStatus(store);
    }

    if (process.env.VITEST === 'true' && !options?.allowTestMode) {
      return this.getStatus(store);
    }

    const provider = resolveAgentRuntimeProvider();
    if (provider.executionMode === 'UNAVAILABLE' || provider.errorCode) {
      clearTimers(state);
      state.enabled = false;
      state.lastError = redactSecrets(
        provider.errorMessage ??
          'Gemini runtime provider is unavailable; autonomous execution remains paused.'
      );
      return this.getStatus(store);
    }

    clearTimers(state);
    state.intervalMs = clampIntervalMs(options?.intervalMs ?? state.intervalMs);
    state.enabled = true;
    state.lastError = null;

    const initialDelay = Math.min(
      Math.max(Math.trunc(options?.initialDelayMs ?? INITIAL_STARTUP_DELAY_MS), 50),
      30_000
    );
    state.nextScheduledAt = new Date(Date.now() + initialDelay).toISOString();

    state.startupTimer = setTimeout(() => {
      state.startupTimer = null;
      if (!state.enabled || state.shuttingDown) return;
      state.nextScheduledAt = new Date(Date.now() + state.intervalMs).toISOString();
      void this.runNextRoutineTaskNow(store);
    }, initialDelay);
    state.startupTimer.unref?.();

    state.intervalTimer = setInterval(() => {
      if (!state.enabled || state.shuttingDown) return;
      state.nextScheduledAt = new Date(Date.now() + state.intervalMs).toISOString();
      void this.runNextRoutineTaskNow(store);
    }, state.intervalMs);
    state.intervalTimer.unref?.();

    return this.getStatus(store);
  },

  pause(store: TrustFabricStore, reason?: string): AutonomousSchedulerSnapshot {
    const state = getOrCreateState(store);
    clearTimers(state);
    state.enabled = false;
    if (reason) {
      state.lastError = redactSecrets(reason);
    }
    return this.getStatus(store);
  },

  async runNextRoutineTaskNow(
    store: TrustFabricStore,
    options?: { agentId?: AgentRuntimeId }
  ): Promise<{
    dispatched: boolean;
    task: AgentRuntimeTaskRecord | null;
    status: AutonomousSchedulerSnapshot;
    reason: string;
  }> {
    AgentRuntimeService.ensureInitialized(store);
    const state = getOrCreateState(store);

    if (state.shuttingDown) {
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason: 'Runtime is shutting down.',
      };
    }

    const provider = resolveAgentRuntimeProvider();
    if (provider.executionMode === 'UNAVAILABLE' || provider.errorCode) {
      const reason = redactSecrets(
        provider.errorMessage ??
          'Gemini provider unavailable (UNAVAILABLE_NO_API_KEY). Cannot execute autonomous task.'
      );
      this.pause(store, reason);
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason,
      };
    }

    if (state.dispatchInFlight) {
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason: 'An autonomous task dispatch is already in progress.',
      };
    }

    if (state.activeTaskId) {
      const existingActive = AgentRuntimeService.getTask(store, state.activeTaskId);
      if (existingActive && !isTerminalTaskStatus(existingActive.status)) {
        return {
          dispatched: false,
          task: existingActive,
          status: this.getStatus(store),
          reason: `Autonomous task '${existingActive.taskId}' is still ${existingActive.status}.`,
        };
      }
      state.activeTaskId = null;
    }

    const queueSnapshot = AgentRuntimeService.getQueueSnapshot(store);
    if (
      queueSnapshot.globalActiveCount >= queueSnapshot.globalMaxConcurrent ||
      queueSnapshot.queuedCount >= 2
    ) {
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason: 'Agent runtime queue is busy; deferring routine task.',
      };
    }

    const scenario = pickScenarioForRun(store, state, options?.agentId);
    if (!scenario) {
      const reason = options?.agentId
        ? `Agent '${options.agentId}' is not available (inactive, offline, or busy) for autonomous execution.`
        : 'No active idle Gemini agent is currently available for routine execution.';
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason,
      };
    }

    state.dispatchInFlight = true;
    try {
      const cycleNum = state.totalDispatched + 1;
      const task = await AgentRuntimeService.createTask(
        store,
        {
          agentId: scenario.agentId,
          taskCategory: scenario.taskCategory,
          objective: scenario.objective,
          context: {
            autonomousRoutine: true,
            routineLabel: scenario.label,
            cycle: cycleNum,
          },
          enqueueAsync: true,
          maxRetries: 1,
          allowCoordinatorDelegation: true,
        },
        buildAutonomousActorContext()
      );

      state.activeTaskId = task.taskId;
      state.lastRunAt = task.createdAt;
      state.totalDispatched += 1;
      state.currentScenarioLabel = `${scenario.agentId} · ${scenario.label}`;
      state.lastError = null;
      state.trackedTaskIds.add(task.taskId);
      state.recentTaskIds.unshift(task.taskId);
      if (state.recentTaskIds.length > 20) {
        state.recentTaskIds.length = 20;
      }

      return {
        dispatched: true,
        task,
        status: this.getStatus(store),
        reason: `Dispatched live Gemini task ${task.taskId} for ${scenario.agentId}.`,
      };
    } catch (err) {
      const reason = redactSecrets(
        err instanceof AgentRuntimeValidationError || err instanceof Error
          ? err.message
          : 'Failed to dispatch autonomous agent task.'
      );
      state.lastError = reason;
      return {
        dispatched: false,
        task: null,
        status: this.getStatus(store),
        reason,
      };
    } finally {
      state.dispatchInFlight = false;
    }
  },

  shutdown(store: TrustFabricStore): void {
    const state = schedulerStateByStore.get(store);
    if (!state) return;
    state.shuttingDown = true;
    state.enabled = false;
    clearTimers(state);
    if (state.unsubscribeBus) {
      state.unsubscribeBus();
      state.unsubscribeBus = null;
    }
  },
};
