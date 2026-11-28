import crypto from 'node:crypto';
import { z } from 'zod';
import type { TrustFabricStore } from '../../store.ts';
import type { EnterpriseRole } from '../../security/rbac.ts';
import { hasPermission } from '../../security/rbac.ts';
import { IdentityService } from '../identityService.ts';
import { redactAgentRuntimeText } from './agentExecutionEngine.ts';
import { AgentPromptRegistry, isRuntimeAgentId } from './agentPromptRegistry.ts';
import type {
  AgentPresenceRecord,
  AgentPresenceStatus,
  AgentRealtimeEvent,
  AgentRealtimeEventType,
  AgentRuntimeId,
} from './agentRuntimeTypes.ts';

const MAX_STORED_REALTIME_EVENTS = 300;
const MAX_PAYLOAD_JSON_BYTES = 8192;

const FORBIDDEN_PAYLOAD_KEY_RE =
  /secret|password|passwd|private[_-]?key|api[_-]?key|system[_-]?instruction|system[_-]?prompt|raw[_-]?credential|authorization|cookie|bearer/i;

export const AGENT_REALTIME_EVENT_TYPES = [
  'task.created',
  'task.queued',
  'task.started',
  'task.progress',
  'task.completed',
  'task.failed',
  'task.cancelled',
  'agent.online',
  'agent.offline',
  'agent.status_changed',
  'agent.message.sent',
  'agent.message.received',
  'agent.message.rejected',
  'security.event',
  'coordinator.assignment.created',
  'coordinator.result.received',
  'agent.memory.updated',
  'rag.document.updated',
] as const;

export const AgentRealtimeEventTypeSchema = z.enum(AGENT_REALTIME_EVENT_TYPES);

export const AgentRealtimeEventSchema = z.object({
  eventId: z.string().min(4).max(64),
  sequence: z.number().int().positive(),
  eventType: AgentRealtimeEventTypeSchema,
  timestamp: z.string().min(10).max(64),
  taskId: z.string().max(80).nullable(),
  rootTaskId: z.string().max(80).nullable(),
  agentId: z.string().max(80).nullable(),
  correlationId: z.string().min(3).max(96),
  ownerActorKey: z.string().max(160).nullable(),
  payload: z.record(z.string(), z.unknown()),
});

export type AgentRealtimeEventListener = (event: AgentRealtimeEvent) => void;

const listenersByStore = new WeakMap<
  TrustFabricStore,
  Set<AgentRealtimeEventListener>
>();

function getListeners(store: TrustFabricStore): Set<AgentRealtimeEventListener> {
  let set = listenersByStore.get(store);
  if (!set) {
    set = new Set<AgentRealtimeEventListener>();
    listenersByStore.set(store, set);
  }
  return set;
}

function genEventId(): string {
  return `EVT-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
}

/**
 * Recursively strips forbidden secret/prompt keys and scrubs credential/key patterns
 * before any real-time event enters the ring buffer or WebSocket broadcast pipeline.
 */
export function sanitizeRealtimePayload(
  value: unknown,
  depth = 0
): Record<string, unknown> {
  const cleanNode = (node: unknown, d: number): unknown => {
    if (d > 5) return '[TRUNCATED_DEPTH]';
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') {
      const scrubbed = redactAgentRuntimeText(node);
      return scrubbed.length > 600 ? `${scrubbed.slice(0, 600)}...[TRUNCATED]` : scrubbed;
    }
    if (typeof node === 'number' || typeof node === 'boolean') {
      return node;
    }
    if (Array.isArray(node)) {
      return node.slice(0, 20).map((item) => cleanNode(item, d + 1));
    }
    if (typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
          continue;
        }
        if (FORBIDDEN_PAYLOAD_KEY_RE.test(k)) {
          out[k] = '[REDACTED_RESTRICTED_FIELD]';
          continue;
        }
        out[k] = cleanNode(v, d + 1);
      }
      return out;
    }
    return String(node);
  };

  const cleaned =
    value && typeof value === 'object' && !Array.isArray(value)
      ? (cleanNode(value, depth) as Record<string, unknown>)
      : { value: cleanNode(value, depth) };

  const serialized = JSON.stringify(cleaned);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_PAYLOAD_JSON_BYTES) {
    return {
      truncated: true,
      summary: redactAgentRuntimeText(serialized.slice(0, 500)),
    };
  }
  return cleaned;
}

export interface RealtimeViewerIdentity {
  actorKey: string;
  rbacRole: EnterpriseRole;
}

const PUBLIC_AGENT_PRESENCE_EVENTS: ReadonlySet<AgentRealtimeEventType> = new Set([
  'agent.online',
  'agent.offline',
  'agent.status_changed',
]);

/**
 * Enforces strict operator authorization on real-time events:
 * - SUPER_ADMIN / SECURITY_ADMIN (`agent_runtime:admin`) may view all runtime events.
 * - Non-admin operators with `agent_runtime:read` (e.g. SECURITY_ANALYST, AUDITOR)
 *   may view global agent presence transitions and their OWN task/message/security events,
 *   NEVER another user's private task activity.
 */
export function canViewerAccessRealtimeEvent(
  viewer: RealtimeViewerIdentity,
  event: AgentRealtimeEvent
): boolean {
  if (!hasPermission(viewer.rbacRole, 'agent_runtime:read')) {
    return false;
  }
  if (hasPermission(viewer.rbacRole, 'agent_runtime:admin')) {
    return true;
  }
  if (PUBLIC_AGENT_PRESENCE_EVENTS.has(event.eventType) && !event.taskId) {
    return true;
  }
  if (!event.ownerActorKey) {
    // Only global agent presence events (without a taskId) are broadcast to non-admin operators;
    // system-wide security.event alerts are restricted to agent_runtime:admin.
    return PUBLIC_AGENT_PRESENCE_EVENTS.has(event.eventType) && !event.taskId;
  }
  if (event.ownerActorKey === 'system:autonomous-operations') {
    return true;
  }
  if (event.ownerActorKey === 'system:security-defense' && !event.taskId) {
    return true;
  }
  return event.ownerActorKey === viewer.actorKey;
}

/**
 * Strips internal authorization routing metadata (`ownerActorKey`) before sending
 * events to client sockets or REST consumers.
 */
export function serializeEventForClient(
  event: AgentRealtimeEvent
): Omit<AgentRealtimeEvent, 'ownerActorKey'> {
  return {
    eventId: event.eventId,
    sequence: event.sequence,
    eventType: event.eventType,
    timestamp: event.timestamp,
    taskId: event.taskId,
    rootTaskId: event.rootTaskId,
    agentId: event.agentId,
    correlationId: event.correlationId,
    payload: event.payload,
  };
}

export const AgentRealtimeEventBus = {
  emit(
    store: TrustFabricStore,
    input: {
      eventType: AgentRealtimeEventType;
      taskId?: string | null;
      rootTaskId?: string | null;
      agentId?: string | null;
      correlationId?: string | null;
      ownerActorKey?: string | null;
      payload?: Record<string, unknown>;
    }
  ): AgentRealtimeEvent {
    store.agentRealtimeEventSequence += 1;
    const nowIso = new Date().toISOString();
    const sanitizedPayload = sanitizeRealtimePayload(input.payload ?? {});
    const correlationId =
      (input.correlationId && input.correlationId.trim()) ||
      (input.rootTaskId ? `COR-${input.rootTaskId}` : null) ||
      (input.taskId ? `COR-${input.taskId}` : null) ||
      `COR-SYS-${store.agentRealtimeEventSequence}`;

    const candidate: AgentRealtimeEvent = {
      eventId: genEventId(),
      sequence: store.agentRealtimeEventSequence,
      eventType: input.eventType,
      timestamp: nowIso,
      taskId: input.taskId ?? null,
      rootTaskId: input.rootTaskId ?? input.taskId ?? null,
      agentId: input.agentId ?? null,
      correlationId,
      ownerActorKey: input.ownerActorKey ?? null,
      payload: sanitizedPayload,
    };

    const validated = AgentRealtimeEventSchema.parse(candidate) as AgentRealtimeEvent;
    store.agentRealtimeEvents.push(validated);
    if (store.agentRealtimeEvents.length > MAX_STORED_REALTIME_EVENTS) {
      store.agentRealtimeEvents.splice(
        0,
        store.agentRealtimeEvents.length - MAX_STORED_REALTIME_EVENTS
      );
    }

    for (const listener of getListeners(store)) {
      try {
        listener(validated);
      } catch {
        // Isolate subscriber faults so a bad listener never interrupts runtime execution
      }
    }

    return validated;
  },

  subscribe(
    store: TrustFabricStore,
    listener: AgentRealtimeEventListener
  ): () => void {
    const set = getListeners(store);
    set.add(listener);
    return () => {
      set.delete(listener);
    };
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
    const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 200);
    const sinceSeq =
      typeof filters?.sinceSequence === 'number' && Number.isFinite(filters.sinceSequence)
        ? filters.sinceSequence
        : 0;

    const matched = store.agentRealtimeEvents.filter((ev) => {
      if (ev.sequence <= sinceSeq) return false;
      if (!canViewerAccessRealtimeEvent(viewer, ev)) return false;
      if (filters?.taskId) {
        if (ev.taskId !== filters.taskId && ev.rootTaskId !== filters.taskId) {
          return false;
        }
      }
      if (filters?.agentId && ev.agentId !== filters.agentId) {
        return false;
      }
      return true;
    });

    return matched.slice(-limit).map(serializeEventForClient);
  },

  // ---------------------------------------------------------------------------
  // Real Agent Presence & Lifecycle Tracking (Synchronized with DELEGATE ZERO)
  // ---------------------------------------------------------------------------

  syncAgentPresence(
    store: TrustFabricStore,
    agentId: AgentRuntimeId,
    options?: { emitTransition?: boolean; reason?: string | null }
  ): AgentPresenceRecord {
    const nowIso = new Date().toISOString();
    const existing = store.agentPresenceStates.get(agentId) ?? null;
    const dzAgent = IdentityService.getAgent(store, agentId);
    const nowMs = Date.now();
    const hasActiveCred =
      store.credentials.some(
        (c) =>
          c.agent_id === agentId &&
          c.is_active &&
          c.revoked_at === null &&
          Date.parse(c.expires_at) > nowMs
      ) && store.agentRuntimeSecrets.has(agentId);
    const hasActiveKey = store.agentCryptoKeys.some(
      (k) => k.agent_id === agentId && k.status === 'ACTIVE'
    );

    const activeTasks = store.agentRuntimeTasks.filter(
      (t) =>
        t.agentId === agentId &&
        (t.status === 'RUNNING' ||
          t.status === 'WAITING_FOR_TOOL' ||
          t.status === 'WAITING_FOR_APPROVAL')
    );

    let derivedStatus: AgentPresenceStatus;
    let disconnectReason: string | null = existing?.disconnectReason ?? null;

    if (!dzAgent || dzAgent.status === 'DEACTIVATED') {
      derivedStatus = 'REVOKED';
      disconnectReason = 'DELEGATE ZERO identity revoked or deactivated.';
    } else if (dzAgent.status !== 'ACTIVE') {
      derivedStatus = 'SUSPENDED';
      disconnectReason = `DELEGATE ZERO status is '${dzAgent.status}'.`;
    } else if (!hasActiveCred || !hasActiveKey) {
      derivedStatus = 'REVOKED';
      disconnectReason = !hasActiveCred
        ? 'No active unexpired DELEGATE ZERO credential.'
        : 'No active Stage 7C Ed25519 signing key.';
    } else if (existing?.status === 'OFFLINE' && existing.disconnectReason) {
      // Preserve explicit operator/runtime offline disconnect until explicitly reconnected
      derivedStatus = 'OFFLINE';
    } else if (activeTasks.length > 0) {
      derivedStatus = 'BUSY';
      disconnectReason = null;
    } else {
      derivedStatus = 'ONLINE';
      disconnectReason = null;
    }

    const nextRecord: AgentPresenceRecord = {
      agentId,
      status: derivedStatus,
      activeTaskId: activeTasks[0]?.taskId ?? null,
      activeTaskCount: activeTasks.length,
      currentActivitySummary:
        activeTasks[0]
          ? `Executing ${activeTasks[0].taskId} (${activeTasks[0].status})`
          : derivedStatus === 'ONLINE'
          ? 'Ready for authorized tasks'
          : disconnectReason,
      lastHeartbeatAt: existing?.lastHeartbeatAt ?? nowIso,
      lastActivityAt: nowIso,
      disconnectReason,
    };

    const prevStatus = existing?.status ?? null;
    store.agentPresenceStates.set(agentId, nextRecord);

    if (options?.emitTransition !== false && prevStatus !== derivedStatus) {
      if (derivedStatus === 'ONLINE' && (prevStatus === null || prevStatus === 'OFFLINE' || prevStatus === 'SUSPENDED')) {
        this.emit(store, {
          eventType: 'agent.online',
          agentId,
          payload: {
            previousStatus: prevStatus,
            status: derivedStatus,
            reason: options?.reason ?? 'Agent identity, credentials, and Ed25519 key verified.',
          },
        });
      } else if (
        derivedStatus === 'OFFLINE' ||
        derivedStatus === 'SUSPENDED' ||
        derivedStatus === 'REVOKED'
      ) {
        this.emit(store, {
          eventType: 'agent.offline',
          agentId,
          payload: {
            previousStatus: prevStatus,
            status: derivedStatus,
            reason: options?.reason ?? disconnectReason ?? 'Agent unavailable.',
          },
        });
        if (derivedStatus === 'SUSPENDED' || derivedStatus === 'REVOKED') {
          this.emit(store, {
            eventType: 'security.event',
            agentId,
            payload: {
              category: 'AGENT_REVOCATION_OR_SUSPENSION',
              severity: 'HIGH',
              status: derivedStatus,
              reason: disconnectReason ?? 'Agent credentials or identity revoked.',
            },
          });
        }
      }

      this.emit(store, {
        eventType: 'agent.status_changed',
        agentId,
        taskId: nextRecord.activeTaskId,
        payload: {
          previousStatus: prevStatus,
          status: derivedStatus,
          activeTaskCount: nextRecord.activeTaskCount,
          currentActivitySummary: nextRecord.currentActivitySummary,
        },
      });
    }

    return nextRecord;
  },

  markAgentDisconnected(
    store: TrustFabricStore,
    agentId: AgentRuntimeId,
    reason: string
  ): AgentPresenceRecord {
    const nowIso = new Date().toISOString();
    const existing = store.agentPresenceStates.get(agentId);
    const prevStatus = existing?.status ?? null;
    const rec: AgentPresenceRecord = {
      agentId,
      status: 'OFFLINE',
      activeTaskId: existing?.activeTaskId ?? null,
      activeTaskCount: existing?.activeTaskCount ?? 0,
      currentActivitySummary: `Disconnected: ${redactAgentRuntimeText(reason)}`,
      lastHeartbeatAt: existing?.lastHeartbeatAt ?? nowIso,
      lastActivityAt: nowIso,
      disconnectReason: redactAgentRuntimeText(reason),
    };
    store.agentPresenceStates.set(agentId, rec);

    if (prevStatus !== 'OFFLINE') {
      this.emit(store, {
        eventType: 'agent.offline',
        agentId,
        taskId: rec.activeTaskId,
        payload: {
          previousStatus: prevStatus,
          status: 'OFFLINE',
          reason: rec.disconnectReason,
        },
      });
      this.emit(store, {
        eventType: 'agent.status_changed',
        agentId,
        taskId: rec.activeTaskId,
        payload: {
          previousStatus: prevStatus,
          status: 'OFFLINE',
          reason: rec.disconnectReason,
        },
      });
    }
    return rec;
  },

  markAgentReconnected(
    store: TrustFabricStore,
    agentId: AgentRuntimeId,
    reason = 'Agent runtime heartbeat restored.'
  ): AgentPresenceRecord {
    const existing = store.agentPresenceStates.get(agentId);
    if (existing) {
      existing.disconnectReason = null;
      existing.status = 'ONLINE';
      existing.lastHeartbeatAt = new Date().toISOString();
    }
    // Always re-verify DELEGATE ZERO status, credentials, and Ed25519 keys — NEVER reactivates revoked/suspended agents!
    return this.syncAgentPresence(store, agentId, {
      emitTransition: true,
      reason,
    });
  },

  recordAgentHeartbeat(
    store: TrustFabricStore,
    agentId: AgentRuntimeId
  ): AgentPresenceRecord {
    const existing = store.agentPresenceStates.get(agentId);
    if (existing && existing.status !== 'OFFLINE') {
      existing.lastHeartbeatAt = new Date().toISOString();
    }
    return this.syncAgentPresence(store, agentId, { emitTransition: true });
  },

  getAgentPresence(
    store: TrustFabricStore,
    agentId: string
  ): AgentPresenceRecord | null {
    if (!isRuntimeAgentId(agentId)) return null;
    return this.syncAgentPresence(store, agentId, { emitTransition: false });
  },

  syncAllRuntimeAgentsPresence(
    store: TrustFabricStore,
    emitTransition = true
  ): AgentPresenceRecord[] {
    return AgentPromptRegistry.listDefinitions().map((def) =>
      this.syncAgentPresence(store, def.agentId, { emitTransition })
    );
  },
};
