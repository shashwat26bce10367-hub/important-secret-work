import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  Cpu,
  Database,
  Lock,
  MessageSquareLock,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  AgentRealtimeClient,
  type RealtimeConnectionStatus,
} from '../../services/agentRealtimeClient';
import { trustfabricApi } from '../../services/api';
import { mapActivityItem } from '../../services/mappers';
import type {
  AgentMemoryCategoryOut,
  AgentMemoryPersistenceDiagnosticsOut,
  AgentMemoryViewOut,
  AgentPresenceStatusOut,
  AgentRealtimeEventOut,
  AgentRuntimeIdOut,
  AgentRuntimeMessageOut,
  AgentRuntimeStatusOut,
  AgentRuntimeTaskOut,
  AgentTaskQueueSnapshotOut,
  AutonomousRuntimeStatusOut,
  BehavioralAgentAssessmentOut,
  ClassificationTier,
} from '../../types/api';
import { AgentActivity, AutonomousAgent, EnterpriseResource, ModuleId } from '../../types/nexus';
import { VirtualList } from '../common/VirtualList';

interface AgentUniverseViewProps {
  agents: AutonomousAgent[];
  resources: EnterpriseResource[];
  selectedAgentId: string | null;
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  behavioralAssessments?: Record<string, BehavioralAgentAssessmentOut>;
  sharedWsStatus?: RealtimeConnectionStatus;
  sharedWsDetail?: string | null;
  sharedRealtimeEvents?: AgentRealtimeEventOut[];
  sharedRuntimeAgents?: AgentRuntimeStatusOut[];
  sharedRuntimeTasks?: AgentRuntimeTaskOut[];
  sharedQueueSnapshot?: AgentTaskQueueSnapshotOut | null;
  sharedRuntimeMessages?: AgentRuntimeMessageOut[];
  sharedAutonomousStatus?: AutonomousRuntimeStatusOut | null;
  autonomousBusy?: boolean;
  autonomousError?: string | null;
  canExecuteAgentRuntime?: boolean;
  onControlAutonomousRuntime?: (
    action: 'START' | 'PAUSE' | 'RUN_NOW',
    agentId?: AgentRuntimeIdOut
  ) => Promise<void> | void;
  onRefreshRuntime?: () => void;
  onRequestAdminModal?: () => void;
  onSelectAgent: (id: string | null) => void;
  onQuarantineAgent: (agentId: string) => void;
  onRestoreAgent: (agentId: string) => void;
  onNavigate: (mod: ModuleId) => void;
}

type RuntimePanelTab = 'runner' | 'memory' | 'messages' | 'events';

function presenceTone(status?: AgentPresenceStatusOut): string {
  switch (status) {
    case 'ONLINE':
      return 'text-emerald-400';
    case 'BUSY':
      return 'text-cyan-300';
    case 'OFFLINE':
      return 'text-slate-400';
    case 'SUSPENDED':
      return 'text-amber-300';
    case 'REVOKED':
      return 'text-rose-400';
    default:
      return 'text-slate-400';
  }
}

export const AgentUniverseView: React.FC<AgentUniverseViewProps> = React.memo(({
  agents,
  resources,
  selectedAgentId,
  apiBaseUrl,
  adminToken,
  backendConnected,
  behavioralAssessments,
  sharedWsStatus,
  sharedWsDetail,
  sharedRealtimeEvents,
  sharedRuntimeAgents,
  sharedRuntimeTasks,
  sharedQueueSnapshot,
  sharedRuntimeMessages,
  sharedAutonomousStatus,
  autonomousBusy = false,
  autonomousError = null,
  canExecuteAgentRuntime = false,
  onControlAutonomousRuntime,
  onRefreshRuntime,
  onRequestAdminModal,
  onSelectAgent,
  onQuarantineAgent,
  onRestoreAgent,
  onNavigate,
}) => {
  const usesSharedStream = sharedWsStatus !== undefined;
  const [statusFilter, setStatusFilter] = useState<'all' | AutonomousAgent['status']>('all');
  const [liveActivities, setLiveActivities] = useState<AgentActivity[] | null>(null);
  const [activityLoading, setActivityLoading] = useState(false);
  const [activityError, setActivityError] = useState<string | null>(null);

  // Phase A & B: Real-Time AI Agent Runtime & Multi-Agent Orchestration state
  const [runtimePanelOpen, setRuntimePanelOpen] = useState(true);
  const [runtimeTab, setRuntimeTab] = useState<RuntimePanelTab>('runner');
  const [localRuntimeAgents, setRuntimeAgents] = useState<AgentRuntimeStatusOut[]>([]);
  const [runtimeAgentId, setRuntimeAgentId] = useState<AgentRuntimeIdOut>('AGT-COORD-001');
  const [runtimeObjective, setRuntimeObjective] = useState(
    'Investigate current synthetic security events and operational health, and provide an evidence-grounded summary.'
  );
  const [runtimeRunning, setRuntimeRunning] = useState(false);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);
  const [activeRuntimeTask, setActiveRuntimeTask] = useState<AgentRuntimeTaskOut | null>(null);
  const [localRecentRuntimeTasks, setRecentRuntimeTasks] = useState<AgentRuntimeTaskOut[]>([]);
  const [localQueueSnapshot, setQueueSnapshot] = useState<AgentTaskQueueSnapshotOut | null>(null);
  const [localRealtimeEvents, setRealtimeEvents] = useState<AgentRealtimeEventOut[]>([]);
  const [localRuntimeMessages, setRuntimeMessages] = useState<AgentRuntimeMessageOut[]>([]);
  const [localWsStatus, setWsStatus] = useState<RealtimeConnectionStatus>('DISCONNECTED');
  const [localWsDetail, setWsDetail] = useState<string | null>(null);

  const runtimeAgents =
    usesSharedStream && sharedRuntimeAgents && sharedRuntimeAgents.length > 0
      ? sharedRuntimeAgents
      : localRuntimeAgents;
  const recentRuntimeTasks =
    usesSharedStream && sharedRuntimeTasks && sharedRuntimeTasks.length > 0
      ? sharedRuntimeTasks
      : localRecentRuntimeTasks;
  const queueSnapshot =
    usesSharedStream && sharedQueueSnapshot ? sharedQueueSnapshot : localQueueSnapshot;
  const realtimeEvents =
    usesSharedStream && sharedRealtimeEvents ? sharedRealtimeEvents : localRealtimeEvents;
  const runtimeMessages =
    usesSharedStream && sharedRuntimeMessages && sharedRuntimeMessages.length > 0
      ? sharedRuntimeMessages
      : localRuntimeMessages;
  const wsStatus = usesSharedStream ? sharedWsStatus : localWsStatus;
  const wsDetail = usesSharedStream ? (sharedWsDetail ?? null) : localWsDetail;

  // Phase C: Persistent Agent Memory state
  const [memories, setMemories] = useState<AgentMemoryViewOut[]>([]);
  const [memoryDiagnostics, setMemoryDiagnostics] =
    useState<AgentMemoryPersistenceDiagnosticsOut | null>(null);
  const [memoryCategoryFilter, setMemoryCategoryFilter] = useState<
    'ALL' | AgentMemoryCategoryOut
  >('ALL');
  const [memorySearchQuery, setMemorySearchQuery] = useState('');
  const [memoryLoading, setMemoryLoading] = useState(false);
  const [memoryBusy, setMemoryBusy] = useState(false);
  const [memoryError, setMemoryError] = useState<string | null>(null);
  const [memoryNotice, setMemoryNotice] = useState<string | null>(null);
  const [newMemTitle, setNewMemTitle] = useState('');
  const [newMemCategory, setNewMemCategory] = useState<AgentMemoryCategoryOut>('SEMANTIC');
  const [newMemScope, setNewMemScope] = useState<
    'AGENT_PRIVATE' | 'SHARED_PUBLIC' | 'DELEGATED_SHARED' | 'SESSION_EPHEMERAL'
  >('AGENT_PRIVATE');
  const [newMemClassification, setNewMemClassification] = useState<ClassificationTier>('INTERNAL');
  const [newMemContent, setNewMemContent] = useState('');

  const wsClientRef = useRef<AgentRealtimeClient | null>(null);
  const activeTaskIdRef = useRef<string | null>(null);
  activeTaskIdRef.current = activeRuntimeTask?.taskId ?? null;

  const filteredAgents =
    statusFilter === 'all' ? agents : agents.filter((a) => a.status === statusFilter);
  const activeAgent = agents.find((a) => a.id === selectedAgentId) ?? null;
  const activeBehavioral = activeAgent ? behavioralAssessments?.[activeAgent.id] ?? null : null;

  useEffect(() => {
    if (!activeAgent || !backendConnected || !adminToken) {
      setLiveActivities(null);
      setActivityError(null);
      return;
    }
    let cancelled = false;
    setActivityLoading(true);
    setActivityError(null);
    trustfabricApi
      .getAgentActivity(apiBaseUrl, activeAgent.id, adminToken)
      .then((rows) => {
        if (!cancelled) {
          setLiveActivities(rows.map(mapActivityItem));
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setActivityError(err instanceof Error ? err.message : 'Failed to load agent activity.');
          setLiveActivities([]);
        }
      })
      .finally(() => {
        if (!cancelled) setActivityLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeAgent?.id, apiBaseUrl, adminToken, backendConnected]);

  // Sync runtime agent selector if user clicks a Phase A/B agent in the roster
  useEffect(() => {
    if (
      selectedAgentId === 'AGT-RES-001' ||
      selectedAgentId === 'AGT-SEC-001' ||
      selectedAgentId === 'AGT-FIN-001' ||
      selectedAgentId === 'AGT-OPS-001' ||
      selectedAgentId === 'AGT-COORD-001'
    ) {
      setRuntimeAgentId(selectedAgentId);
    }
  }, [selectedAgentId]);

  const loadRuntimeState = useCallback(async () => {
    if (!backendConnected || !adminToken) return;
    if (onRefreshRuntime) {
      onRefreshRuntime();
    }
    try {
      const [agentsRes, tasksRes, queueRes, messagesRes, eventsRes] = await Promise.all([
        trustfabricApi.listAgentRuntimeAgents(apiBaseUrl, adminToken),
        trustfabricApi.listAgentRuntimeTasks(apiBaseUrl, adminToken, { limit: 12 }),
        trustfabricApi.getAgentRuntimeQueue(apiBaseUrl, adminToken),
        trustfabricApi.listAgentRuntimeMessages(apiBaseUrl, adminToken, { limit: 40 }),
        trustfabricApi.listAgentRuntimeEvents(apiBaseUrl, adminToken, { limit: 60 }),
      ]);
      setRuntimeAgents(agentsRes.agents);
      setRecentRuntimeTasks(tasksRes.tasks);
      setQueueSnapshot(queueRes.queue);
      setRuntimeMessages(messagesRes.messages);
      setRealtimeEvents((prev) => {
        const merged = new Map<string, AgentRealtimeEventOut>();
        for (const ev of prev) merged.set(ev.eventId, ev);
        for (const ev of eventsRes.events) merged.set(ev.eventId, ev);
        return Array.from(merged.values())
          .sort((a, b) => b.sequence - a.sequence)
          .slice(0, 80);
      });
      if (activeTaskIdRef.current) {
        const updatedActive = tasksRes.tasks.find(
          (t) => t.taskId === activeTaskIdRef.current
        );
        if (updatedActive) {
          setActiveRuntimeTask(updatedActive);
        }
      }
      setRuntimeError(null);
    } catch (err: unknown) {
      setRuntimeError(
        err instanceof Error ? err.message : 'Failed to load agent runtime state.'
      );
    }
  }, [apiBaseUrl, adminToken, backendConnected, onRefreshRuntime]);

  const loadMemories = useCallback(async () => {
    if (!backendConnected || !adminToken) return;
    setMemoryLoading(true);
    try {
      const res = await trustfabricApi.listAgentRuntimeMemories(apiBaseUrl, adminToken, {
        agentId: runtimeAgentId,
        category: memoryCategoryFilter === 'ALL' ? undefined : memoryCategoryFilter,
        query: memorySearchQuery.trim() || undefined,
        limit: 40,
      });
      setMemories(res.memories);
      setMemoryDiagnostics(res.diagnostics);
      setMemoryError(null);
    } catch (err: unknown) {
      setMemoryError(
        err instanceof Error ? err.message : 'Failed to load agent memories.'
      );
    } finally {
      setMemoryLoading(false);
    }
  }, [apiBaseUrl, adminToken, backendConnected, runtimeAgentId, memoryCategoryFilter, memorySearchQuery]);

  // Keep activeRuntimeTask synchronized with shared WS updates and auto-select newest task
  useEffect(() => {
    if (recentRuntimeTasks.length === 0) return;
    if (!activeTaskIdRef.current) {
      const preferred =
        recentRuntimeTasks.find(
          (t) =>
            t.status === 'RUNNING' ||
            t.status === 'WAITING_FOR_TOOL' ||
            t.status === 'QUEUED' ||
            t.status === 'PENDING'
        ) ?? recentRuntimeTasks[0];
      setActiveRuntimeTask(preferred);
      return;
    }
    const updated = recentRuntimeTasks.find((t) => t.taskId === activeTaskIdRef.current);
    if (updated) {
      setActiveRuntimeTask(updated);
    }
  }, [recentRuntimeTasks]);

  // Refresh snapshot when panel opens or agent/memory filter changes
  useEffect(() => {
    if (runtimePanelOpen && backendConnected && adminToken) {
      void loadRuntimeState();
      void loadMemories();
    }
  }, [runtimePanelOpen, backendConnected, adminToken, loadRuntimeState, loadMemories]);

  // Live step refresh while a task is actively running so step-by-step Gemini progress stays visible
  const isActiveTaskRunning =
    activeRuntimeTask !== null &&
    (activeRuntimeTask.status === 'PENDING' ||
      activeRuntimeTask.status === 'QUEUED' ||
      activeRuntimeTask.status === 'RUNNING' ||
      activeRuntimeTask.status === 'WAITING_FOR_TOOL');

  useEffect(() => {
    if (!isActiveTaskRunning || !backendConnected || !adminToken) return;
    // Skip aggressive 1.8s polling when WebSocket push telemetry is actively CONNECTED
    if (wsStatus === 'CONNECTED') return;
    const pollId = window.setInterval(() => {
      void loadRuntimeState();
    }, 2500);
    return () => window.clearInterval(pollId);
  }, [isActiveTaskRunning, wsStatus, backendConnected, adminToken, loadRuntimeState]);

  // Phase B: Connect authenticated WebSocket channel ONLY when standalone (shared stream is managed by App.tsx)
  useEffect(() => {
    if (usesSharedStream || !runtimePanelOpen || !backendConnected || !adminToken) {
      if (wsClientRef.current) {
        wsClientRef.current.disconnect();
        wsClientRef.current = null;
      }
      if (!usesSharedStream) setWsStatus('DISCONNECTED');
      return;
    }

    const client = new AgentRealtimeClient(apiBaseUrl, adminToken, {
      onStatusChange: (status, detail) => {
        setWsStatus(status);
        setWsDetail(detail ?? null);
      },
      onSnapshot: (snapshot) => {
        if (snapshot.agents) setRuntimeAgents(snapshot.agents);
        if (snapshot.queue) setQueueSnapshot(snapshot.queue);
      },
      onEvent: (event) => {
        setRealtimeEvents((prev) => {
          if (prev.some((e) => e.eventId === event.eventId)) return prev;
          return [event, ...prev].slice(0, 80);
        });

        // Update agent presence in-place on presence events
        if (
          event.agentId &&
          (event.eventType === 'agent.online' ||
            event.eventType === 'agent.offline' ||
            event.eventType === 'agent.status_changed')
        ) {
          const nextPresence =
            typeof event.payload.status === 'string'
              ? (event.payload.status as AgentPresenceStatusOut)
              : undefined;
          const nextSummary =
            typeof event.payload.currentActivitySummary === 'string'
              ? event.payload.currentActivitySummary
              : typeof event.payload.reason === 'string'
              ? event.payload.reason
              : undefined;
          if (nextPresence) {
            setRuntimeAgents((prev) =>
              prev.map((a) =>
                a.agentId === event.agentId
                  ? {
                      ...a,
                      presenceStatus: nextPresence,
                      currentActivitySummary:
                        nextSummary ?? a.currentActivitySummary,
                    }
                  : a
              )
            );
          }
        }

        // Refresh full task/message/queue/memory state on key lifecycle transitions
        if (
          event.eventType === 'task.completed' ||
          event.eventType === 'task.failed' ||
          event.eventType === 'task.cancelled' ||
          event.eventType === 'task.started' ||
          event.eventType === 'task.progress' ||
          event.eventType === 'task.queued' ||
          event.eventType === 'coordinator.assignment.created' ||
          event.eventType === 'coordinator.result.received' ||
          event.eventType === 'agent.message.received' ||
          event.eventType === 'agent.message.rejected' ||
          event.eventType === 'agent.memory.updated' ||
          event.eventType === 'rag.document.updated'
        ) {
          void loadRuntimeState();
          if (
            event.eventType === 'agent.memory.updated' ||
            event.eventType === 'task.completed'
          ) {
            void loadMemories();
          }
        }
      },
      onError: (_code, message) => {
        setRuntimeError(message);
      },
    });

    wsClientRef.current = client;
    client.connect();

    return () => {
      client.disconnect();
      if (wsClientRef.current === client) {
        wsClientRef.current = null;
      }
    };
  }, [usesSharedStream, runtimePanelOpen, backendConnected, adminToken, apiBaseUrl, loadRuntimeState, loadMemories]);

  const handleRunRuntimeTask = async () => {
    if (!backendConnected || !adminToken || runtimeRunning) return;
    const trimmed = runtimeObjective.trim();
    if (trimmed.length < 4) {
      setRuntimeError('Enter a task objective of at least 4 characters.');
      return;
    }
    setRuntimeRunning(true);
    setRuntimeError(null);
    try {
      const created = await trustfabricApi.createAgentRuntimeTask(
        apiBaseUrl,
        {
          agent_id: runtimeAgentId,
          objective: trimmed,
          enqueue_async: true,
          max_retries: 1,
        },
        adminToken
      );
      setActiveRuntimeTask(created.task);
      await loadRuntimeState();
    } catch (err: unknown) {
      setRuntimeError(
        err instanceof Error ? err.message : 'Agent runtime execution failed.'
      );
    } finally {
      setRuntimeRunning(false);
    }
  };

  const handleCancelRuntimeTask = async (taskId: string) => {
    if (!backendConnected || !adminToken) return;
    try {
      const res = await trustfabricApi.cancelAgentRuntimeTask(
        apiBaseUrl,
        taskId,
        'Cancelled by operator from Agent Universe.',
        adminToken
      );
      setActiveRuntimeTask(res.task);
      await loadRuntimeState();
    } catch (err: unknown) {
      setRuntimeError(
        err instanceof Error ? err.message : 'Failed to cancel task.'
      );
    }
  };

  const handleRetryRuntimeTask = async (taskId: string) => {
    if (!backendConnected || !adminToken) return;
    setRuntimeError(null);
    try {
      const res = await trustfabricApi.retryAgentRuntimeTask(
        apiBaseUrl,
        taskId,
        { enqueue_async: true },
        adminToken
      );
      setActiveRuntimeTask(res.task);
      await loadRuntimeState();
    } catch (err: unknown) {
      setRuntimeError(
        err instanceof Error ? err.message : 'Failed to retry task.'
      );
    }
  };

  const handleCreateMemory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backendConnected || !adminToken || memoryBusy) return;
    if (newMemTitle.trim().length < 2 || newMemContent.trim().length < 4) {
      setMemoryError('Provide a title (2+ chars) and memory content (4+ chars).');
      return;
    }
    setMemoryBusy(true);
    setMemoryError(null);
    setMemoryNotice(null);
    try {
      const res = await trustfabricApi.createAgentRuntimeMemory(
        apiBaseUrl,
        {
          agent_id: runtimeAgentId,
          category: newMemCategory,
          scope: newMemScope,
          classification: newMemClassification,
          title: newMemTitle.trim(),
          content: newMemContent.trim(),
          persist_to_firestore: true,
        },
        adminToken
      );
      if (!res.ok) {
        setMemoryError(`${res.decision}: ${res.detail}`);
      } else {
        setNewMemTitle('');
        setNewMemContent('');
        setMemoryNotice(
          `${res.decision} · ${res.memory?.memoryId ?? 'Stored'} (${res.persistenceScope}${res.auditRecordId ? ` · Audit ${res.auditRecordId}` : ''})`
        );
      }
      await loadMemories();
    } catch (err: unknown) {
      setMemoryError(
        err instanceof Error ? err.message : 'Failed to store memory.'
      );
    } finally {
      setMemoryBusy(false);
    }
  };

  const handleDeleteMemory = async (memoryId: string) => {
    if (!backendConnected || !adminToken || memoryBusy) return;
    setMemoryBusy(true);
    setMemoryError(null);
    try {
      const res = await trustfabricApi.deleteAgentRuntimeMemory(
        apiBaseUrl,
        memoryId,
        adminToken
      );
      setMemoryNotice(res.detail);
      await loadMemories();
    } catch (err: unknown) {
      setMemoryError(
        err instanceof Error ? err.message : 'Failed to delete memory.'
      );
    } finally {
      setMemoryBusy(false);
    }
  };

  const handleRehydrateMemories = async () => {
    if (!backendConnected || !adminToken || memoryBusy) return;
    setMemoryBusy(true);
    setMemoryError(null);
    try {
      const res = await trustfabricApi.rehydrateAgentRuntimeMemories(
        apiBaseUrl,
        adminToken
      );
      if (res.ok) {
        setMemoryNotice(`${res.reason} (${res.persistenceScope})`);
      } else {
        setMemoryError(res.reason);
      }
      await loadMemories();
    } catch (err: unknown) {
      setMemoryError(
        err instanceof Error ? err.message : 'Memory rehydration failed.'
      );
    } finally {
      setMemoryBusy(false);
    }
  };

  const handlePurgeExpiredMemories = async () => {
    if (!backendConnected || !adminToken || memoryBusy) return;
    setMemoryBusy(true);
    setMemoryError(null);
    try {
      const res = await trustfabricApi.purgeExpiredAgentRuntimeMemories(
        apiBaseUrl,
        adminToken
      );
      setMemoryNotice(`Purged ${res.purgedCount} expired memory record(s).`);
      await loadMemories();
    } catch (err: unknown) {
      setMemoryError(
        err instanceof Error ? err.message : 'Failed to purge expired memories.'
      );
    } finally {
      setMemoryBusy(false);
    }
  };

  const selectedRuntimeAgent =
    runtimeAgents.find((a) => a.agentId === runtimeAgentId) ?? null;

  const displayedActivities =
    liveActivities !== null ? liveActivities : activeAgent?.activities ?? [];

  const securityEventCount = realtimeEvents.filter(
    (e) => e.eventType === 'security.event' || e.eventType === 'agent.message.rejected'
  ).length;

  return (
    <div className="pointer-events-none fixed inset-0 z-20 pt-20 pb-20 px-6 flex justify-between items-stretch gap-6">
      {/* Left Floating Spatial Roster */}
      <div className="pointer-events-auto w-[340px] max-w-full obsidian-glass rounded-2xl p-4 flex flex-col overflow-hidden">
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
          <div>
            <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">Spatial Ecosystem</p>
            <h1 className="font-display text-lg font-semibold text-slate-100">Agent Universe</h1>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono-tech text-xs text-slate-400 tabular-nums">
              {filteredAgents.length} entities
            </span>
            <button
              type="button"
              onClick={() => setRuntimePanelOpen((v) => !v)}
              className={`px-2 py-1 rounded-lg border text-[11px] font-medium flex items-center gap-1 transition-colors ${
                runtimePanelOpen
                  ? 'bg-cyan-500/20 border-cyan-400/60 text-cyan-200'
                  : 'bg-slate-900/80 border-slate-700 text-slate-300 hover:border-cyan-400/50'
              }`}
            >
              <Bot className="w-3.5 h-3.5 text-cyan-400" />
              <span>AI Runtime</span>
            </button>
          </div>
        </div>

        {/* Filter Segmented Control */}
        <div className="flex items-center gap-1 p-1 mt-3 rounded-lg bg-slate-950/80 border border-slate-800/80 overflow-x-auto">
          {(['all', 'trusted', 'elevated', 'suspicious', 'quarantined'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setStatusFilter(f)}
              className={`px-2 py-1 rounded text-[11px] font-medium capitalize transition-colors whitespace-nowrap shrink-0 ${
                statusFilter === f
                  ? 'bg-cyan-500/20 text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f}
            </button>
          ))}
        </div>

        {/* Agent Entity Selector List */}
        <div className="mt-3 flex-1 overflow-y-auto space-y-2 pr-1">
          {filteredAgents.length === 0 ? (
            <p className="text-xs text-slate-500 py-6 text-center">
              No agents match filter "{statusFilter}".
            </p>
          ) : (
            filteredAgents.map((agent) => {
              const isSelected = selectedAgentId === agent.id;
              const runtimeMatch = runtimeAgents.find((r) => r.agentId === agent.id);
              const statusColor =
                agent.status === 'quarantined'
                  ? 'text-rose-400'
                  : agent.status === 'suspicious'
                  ? 'text-amber-300'
                  : agent.status === 'elevated'
                  ? 'text-indigo-300'
                  : 'text-cyan-300';

              return (
                <button
                  key={agent.id}
                  type="button"
                  onClick={() => onSelectAgent(isSelected ? null : agent.id)}
                  className={`w-full text-left p-3 rounded-xl border transition-all ${
                    isSelected
                      ? 'bg-cyan-950/60 border-cyan-400/70'
                      : 'bg-slate-900/55 border-slate-800/80 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Cpu className={`w-4 h-4 shrink-0 ${statusColor}`} />
                      <span className="font-display text-sm font-semibold text-slate-100 truncate">
                        {agent.name}
                      </span>
                    </div>
                    <span className="font-mono-tech text-xs text-slate-200 tabular-nums shrink-0">
                      {agent.trustScore}%
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 truncate">{agent.role}</p>
                  <div className="flex items-center gap-2 text-[11px] text-slate-500 mt-2">
                    <span className={`capitalize font-medium ${statusColor}`}>{agent.status}</span>
                    {runtimeMatch?.presenceStatus && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span
                          className={`font-mono-tech text-[10px] ${presenceTone(
                            runtimeMatch.presenceStatus
                          )}`}
                        >
                          {runtimeMatch.presenceStatus}
                        </span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="font-mono-tech">{agent.id}</span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Contextual Agent Dossier */}
      {activeAgent && (
        <div className="pointer-events-auto w-[430px] max-w-full obsidian-glass rounded-2xl p-5 flex flex-col overflow-hidden">
          <div className="flex items-start justify-between gap-3 pb-3.5 border-b border-slate-800/80">
            <div>
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <span className="font-mono-tech text-cyan-400">{activeAgent.id}</span>
                <span aria-hidden="true">·</span>
                <span>{activeAgent.model}</span>
                <span aria-hidden="true">·</span>
                <span>L{activeAgent.delegationDepth}</span>
              </div>
              <h2 className="font-display text-xl font-semibold text-slate-100 mt-0.5">
                {activeAgent.name}
              </h2>
              <p className="text-xs text-slate-400">{activeAgent.role}</p>
            </div>
            <button
              type="button"
              onClick={() => onSelectAgent(null)}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
              aria-label="Clear selected agent"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="flex-1 overflow-y-auto space-y-4 mt-4 pr-1">
            {/* Risk Profile Strip */}
            <div className="grid grid-cols-3 gap-2.5">
              <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800">
                <p className="text-[11px] text-slate-400">Trust Score</p>
                <p className="font-mono-tech text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                  {activeAgent.trustScore}%
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800">
                <p className="text-[11px] text-slate-400">Risk Profile</p>
                <p
                  className={`font-display text-base font-semibold capitalize mt-0.5 ${
                    activeAgent.riskLevel === 'critical'
                      ? 'text-rose-400'
                      : activeAgent.riskLevel === 'high'
                      ? 'text-amber-300'
                      : 'text-emerald-400'
                  }`}
                >
                  {activeAgent.riskLevel}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800">
                <p className="text-[11px] text-slate-400">Drift Index</p>
                <p className="font-mono-tech text-lg font-semibold text-slate-100 tabular-nums mt-0.5">
                  {activeAgent.anomalyDrift.toFixed(2)}
                </p>
              </div>
            </div>

            {/* Stage 4C Behavioral Intelligence Profile */}
            {activeBehavioral && (
              <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-cyan-300">Behavioral Intelligence</span>
                  <span className="font-mono-tech text-[10px] text-slate-300">
                    {activeBehavioral.risk.detection_status}
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2 font-mono-tech text-[11px]">
                  <div>
                    <span className="text-slate-500 block text-[10px]">Beh. Risk</span>
                    <span className="text-slate-100 tabular-nums">
                      {activeBehavioral.risk.risk_score}/100
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px]">Confidence</span>
                    <span className="text-cyan-300 tabular-nums">
                      {Math.round(activeBehavioral.baseline.baseline_confidence * 100)}%
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px]">Anomalies</span>
                    <span className="text-amber-300 tabular-nums">
                      {activeBehavioral.anomaly_count}
                    </span>
                  </div>
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-400">
                  <span>Baseline: {activeBehavioral.baseline.baseline_type}</span>
                  <button
                    type="button"
                    onClick={() => onNavigate('analytics')}
                    className="text-cyan-400 hover:text-cyan-300"
                  >
                    Inspect Profile
                  </button>
                </div>
              </div>
            )}

            {/* Cryptographic Identity */}
            <div>
              <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                Cryptographic Identity & Lineage
              </h3>
              <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-1.5 text-xs">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">DID</span>
                  <span className="font-mono-tech text-cyan-300 truncate">{activeAgent.did}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Delegator</span>
                  <span className="text-slate-200 truncate">{activeAgent.delegator}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Key Fingerprint</span>
                  <span className="font-mono-tech text-slate-400 truncate">
                    {activeAgent.publicKeyFingerprint}
                  </span>
                </div>
              </div>
            </div>

            {/* Highlighted Connected Resources */}
            <div>
              <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                Connected Enterprise Resources
              </h3>
              <div className="space-y-1.5">
                {activeAgent.connectedResources.length === 0 ? (
                  <p className="text-xs text-slate-500">No active resource permissions assigned.</p>
                ) : (
                  activeAgent.connectedResources.map((resId) => {
                    const res = resources.find((r) => r.id === resId);
                    if (!res) return null;
                    return (
                      <div
                        key={res.id}
                        className={`p-2.5 rounded-xl border flex items-center justify-between gap-2 ${
                          res.isDecoy
                            ? 'bg-rose-950/40 border-rose-500/40'
                            : 'bg-slate-900/60 border-slate-800'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <Database
                            className={`w-3.5 h-3.5 shrink-0 ${
                              res.isDecoy ? 'text-rose-400' : 'text-violet-400'
                            }`}
                          />
                          <span className="text-xs font-medium text-slate-200 truncate">
                            {res.name}
                          </span>
                        </div>
                        <span className="font-mono-tech text-[10px] uppercase text-slate-400 shrink-0">
                          {res.isDecoy ? 'Honeypot' : res.classification}
                        </span>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Permissions */}
            <div>
              <h3 className="text-xs font-medium text-slate-300 mb-1.5">Permission Boundaries</h3>
              <div className="p-3 rounded-xl bg-slate-900/50 border border-slate-800 space-y-1.5">
                {activeAgent.permissions.map((perm) => (
                  <div key={perm} className="flex items-center gap-2 text-xs font-mono-tech text-slate-300">
                    <Lock className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span className="break-all">{perm}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Activity Timeline */}
            <div>
              <h3 className="text-xs font-medium text-slate-300 mb-1.5">
                Gateway Activity Timeline
              </h3>
              {activityLoading ? (
                <p className="text-xs text-slate-400 py-2">Loading gateway activity...</p>
              ) : activityError ? (
                <p className="text-xs text-rose-300 py-2">{activityError}</p>
              ) : displayedActivities.length === 0 ? (
                <p className="text-xs text-slate-500 py-2">
                  No gateway requests recorded for {activeAgent.id} yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {displayedActivities.map((act) => (
                    <div
                      key={act.id}
                      className="p-2.5 rounded-xl bg-slate-900/60 border border-slate-800 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tech text-[11px] text-slate-400">
                          {act.timestamp}
                        </span>
                        <span
                          className={`font-mono-tech text-[10px] uppercase ${
                            act.verdict === 'authorized'
                              ? 'text-emerald-400'
                              : 'text-rose-400'
                          }`}
                        >
                          {act.verdict}
                        </span>
                      </div>
                      <p className="font-mono-tech text-[11px] text-cyan-200 mt-1 break-all">
                        {act.action}
                      </p>
                      <p className="text-[11px] text-slate-400 mt-1">{act.reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Action Footer */}
          <div className="mt-4 pt-3.5 border-t border-slate-800/80 flex items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate('identity')}
              className="flex-1 py-2 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100 transition-colors whitespace-nowrap flex items-center justify-center gap-1.5"
            >
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span>Delegate Zero Lab</span>
            </button>
            {activeAgent.status === 'quarantined' ? (
              <button
                type="button"
                onClick={() => onRestoreAgent(activeAgent.id)}
                className="py-2 px-3 rounded-lg bg-emerald-500/15 border border-emerald-400/40 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25 transition-colors whitespace-nowrap flex items-center gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Activate</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onQuarantineAgent(activeAgent.id)}
                className="py-2 px-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs font-medium text-rose-300 hover:bg-rose-500/25 transition-colors whitespace-nowrap flex items-center gap-1.5"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Suspend</span>
              </button>
            )}
          </div>
        </div>
      )}

      {/* Phase B: Real-Time Multi-Agent Communication & Secure Orchestration Panel */}
      {runtimePanelOpen && (
        <div className="pointer-events-auto w-[460px] max-w-full obsidian-glass rounded-2xl p-5 flex flex-col overflow-hidden">
          <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800/80">
            <div>
              <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                Real-Time Multi-Agent Orchestration
              </p>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Live AI Agent Runtime
              </h2>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void loadRuntimeState()}
                className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800"
                title="Refresh runtime state"
                aria-label="Refresh runtime state"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setRuntimePanelOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                aria-label="Close AI Runtime Panel"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {!backendConnected || !adminToken ? (
            <div className="mt-4 space-y-3">
              <p className="text-xs text-amber-300">
                {!backendConnected
                  ? 'Connecting to the TRUSTFABRIC backend runtime...'
                  : 'Sign in with your operator session to connect to /ws/agent-runtime and run live Gemini agents in real time.'}
              </p>
              {backendConnected && !adminToken && onRequestAdminModal && (
                <button
                  type="button"
                  onClick={onRequestAdminModal}
                  className="w-full py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 text-xs font-medium flex items-center justify-center gap-1.5"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Unlock Operator Session</span>
                </button>
              )}
            </div>
          ) : (
            <>
              {/* Live WebSocket + Queue Status Strip */}
              <div className="mt-2.5 px-2.5 py-2 rounded-lg bg-slate-950/85 border border-slate-800 flex items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-1.5 min-w-0">
                  {wsStatus === 'CONNECTED' ? (
                    <Wifi className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  ) : (
                    <WifiOff className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  )}
                  <span
                    className={`font-mono-tech ${
                      wsStatus === 'CONNECTED'
                        ? 'text-emerald-400'
                        : wsStatus === 'AUTH_ERROR'
                        ? 'text-rose-400'
                        : 'text-amber-300'
                    }`}
                  >
                    WS {wsStatus}
                  </span>
                  {wsDetail && (
                    <span className="text-slate-500 truncate">· {wsDetail}</span>
                  )}
                </div>
                {queueSnapshot && (
                  <span className="font-mono-tech text-[10px] text-slate-400 shrink-0 tabular-nums">
                    Active {queueSnapshot.globalActiveCount}/{queueSnapshot.globalMaxConcurrent} · Queued {queueSnapshot.queuedCount}
                  </span>
                )}
              </div>

              {/* Sub-navigation Tabs */}
              <div className="grid grid-cols-4 gap-1 p-1 mt-2.5 rounded-lg bg-slate-950/80 border border-slate-800/80 text-[11px]">
                <button
                  type="button"
                  onClick={() => setRuntimeTab('runner')}
                  className={`py-1.5 px-1.5 rounded font-medium flex items-center justify-center gap-1 transition-colors whitespace-nowrap ${
                    runtimeTab === 'runner'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Bot className="w-3 h-3 shrink-0" />
                  <span>Runner</span>
                </button>
                <button
                  type="button"
                  onClick={() => setRuntimeTab('memory')}
                  className={`py-1.5 px-1.5 rounded font-medium flex items-center justify-center gap-1 transition-colors whitespace-nowrap ${
                    runtimeTab === 'memory'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Database className="w-3 h-3 shrink-0" />
                  <span>Mem ({memories.length})</span>
                </button>
                <button
                  type="button"
                  onClick={() => setRuntimeTab('messages')}
                  className={`py-1.5 px-1.5 rounded font-medium flex items-center justify-center gap-1 transition-colors whitespace-nowrap ${
                    runtimeTab === 'messages'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <MessageSquareLock className="w-3 h-3 shrink-0" />
                  <span>A2A ({runtimeMessages.length})</span>
                </button>
                <button
                  type="button"
                  onClick={() => setRuntimeTab('events')}
                  className={`py-1.5 px-1.5 rounded font-medium flex items-center justify-center gap-1 transition-colors whitespace-nowrap ${
                    runtimeTab === 'events'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Radio className="w-3 h-3 shrink-0" />
                  <span>
                    Events{securityEventCount > 0 ? ` (${securityEventCount}!)` : ''}
                  </span>
                </button>
              </div>

              {runtimeTab === 'runner' && (
                <div className="flex-1 overflow-y-auto space-y-3 mt-3 pr-1 text-xs">
                  {/* Autonomous Routine Gemini Loop Bar */}
                  <div className="p-2.5 rounded-xl bg-slate-950/85 border border-slate-800 space-y-2 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-cyan-300 font-semibold">
                        Autonomous Agent Work
                      </span>
                      <span
                        className={`font-mono-tech text-[10px] ${
                          sharedAutonomousStatus?.providerExecutionMode === 'UNAVAILABLE'
                            ? 'text-rose-300'
                            : sharedAutonomousStatus?.enabled
                            ? 'text-emerald-400'
                            : 'text-amber-300'
                        }`}
                      >
                        {sharedAutonomousStatus?.providerExecutionMode === 'UNAVAILABLE'
                          ? 'UNAVAILABLE (NO KEY)'
                          : sharedAutonomousStatus?.enabled
                          ? `ACTIVE · ${sharedAutonomousStatus.totalCompleted} done`
                          : 'PAUSED'}
                      </span>
                    </div>
                    {sharedAutonomousStatus?.currentScenarioLabel && (
                      <p className="text-[10px] text-slate-400 truncate">
                        Latest cycle: {sharedAutonomousStatus.currentScenarioLabel}
                      </p>
                    )}
                    {autonomousError && (
                      <p className="text-[10px] text-rose-300">{autonomousError}</p>
                    )}
                    {canExecuteAgentRuntime && onControlAutonomousRuntime && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={autonomousBusy}
                          onClick={() =>
                            void onControlAutonomousRuntime(
                              sharedAutonomousStatus?.enabled ? 'PAUSE' : 'START'
                            )
                          }
                          className="py-1 px-2 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-400/50 text-[10px] text-slate-200 disabled:opacity-45 flex items-center gap-1"
                        >
                          {sharedAutonomousStatus?.enabled ? (
                            <>
                              <Pause className="w-3 h-3 text-amber-300" />
                              <span>Pause Auto</span>
                            </>
                          ) : (
                            <>
                              <Play className="w-3 h-3 text-emerald-300" />
                              <span>Enable Auto</span>
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          disabled={autonomousBusy}
                          onClick={() =>
                            void onControlAutonomousRuntime('RUN_NOW', runtimeAgentId)
                          }
                          className="flex-1 py-1 px-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-[10px] font-medium text-cyan-100 disabled:opacity-45 flex items-center justify-center gap-1"
                        >
                          <Play className="w-3 h-3" />
                          <span>
                            {autonomousBusy
                              ? 'Dispatching...'
                              : `Run Normal Task (${runtimeAgentId.replace('AGT-', '').replace('-001', '')})`}
                          </span>
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Real Agent Presence Strip */}
                  {runtimeAgents.length > 0 && (
                    <div className="grid grid-cols-5 gap-1">
                      {runtimeAgents.map((ag) => (
                        <button
                          key={ag.agentId}
                          type="button"
                          onClick={() => setRuntimeAgentId(ag.agentId)}
                          className={`p-1.5 rounded-lg border text-left transition-colors ${
                            runtimeAgentId === ag.agentId
                              ? 'bg-cyan-950/60 border-cyan-400/60'
                              : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                          }`}
                        >
                          <div className="font-mono-tech text-[9px] text-slate-300 truncate">
                            {ag.agentId.replace('AGT-', '').replace('-001', '')}
                          </div>
                          <div
                            className={`font-mono-tech text-[9px] uppercase ${presenceTone(
                              ag.presenceStatus
                            )}`}
                          >
                            {ag.presenceStatus ?? 'ONLINE'}
                          </div>
                        </button>
                      ))}
                    </div>
                  )}

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">
                      Select Runtime Agent
                    </label>
                    <select
                      value={runtimeAgentId}
                      onChange={(e) => setRuntimeAgentId(e.target.value as AgentRuntimeIdOut)}
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                    >
                      <option value="AGT-COORD-001">AGT-COORD-001 — Coordinator Agent (DAG Multi-Agent)</option>
                      <option value="AGT-RES-001">AGT-RES-001 — Research Agent</option>
                      <option value="AGT-SEC-001">AGT-SEC-001 — Security Agent</option>
                      <option value="AGT-FIN-001">AGT-FIN-001 — Finance Agent (Synthetic)</option>
                      <option value="AGT-OPS-001">AGT-OPS-001 — Operations Agent</option>
                    </select>
                  </div>

                  {selectedRuntimeAgent && (
                    <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-400">Presence / DELEGATE ZERO</span>
                        <span className="font-mono-tech text-slate-200">
                          <span className={presenceTone(selectedRuntimeAgent.presenceStatus)}>
                            {selectedRuntimeAgent.presenceStatus ?? 'ONLINE'}
                          </span>
                          {' · '}
                          {selectedRuntimeAgent.delegateZeroStatus}
                          {' · '}
                          {selectedRuntimeAgent.ed25519KeyActive ? 'Ed25519' : 'No Key'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-400">Provider Readiness</span>
                        <span
                          className={`font-mono-tech ${
                            selectedRuntimeAgent.providerReadiness === 'READY_LIVE_GEMINI'
                              ? 'text-emerald-400'
                              : 'text-amber-300'
                          }`}
                        >
                          {selectedRuntimeAgent.providerReadiness}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-400">Model / Scope</span>
                        <span className="font-mono-tech text-cyan-300">
                          {selectedRuntimeAgent.model} · RAM
                        </span>
                      </div>
                    </div>
                  )}

                  <div>
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <label className="block text-[11px] text-slate-400">
                        Task Objective
                      </label>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => {
                            setRuntimeAgentId('AGT-COORD-001');
                            setRuntimeObjective(
                              'Coordinate a live security and operational health audit across recent synthetic events and summarize priority findings.'
                            );
                          }}
                          className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-slate-300 hover:text-cyan-200 hover:border-cyan-400/50"
                        >
                          Multi-Agent Audit
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setRuntimeAgentId('AGT-SEC-001');
                            setRuntimeObjective(
                              'Inspect recent synthetic security events and evaluate suspicious agent activity with defensive recommendations.'
                            );
                          }}
                          className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-slate-300 hover:text-cyan-200 hover:border-cyan-400/50"
                        >
                          Threat Triage
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setRuntimeAgentId('AGT-FIN-001');
                            setRuntimeObjective(
                              'Review synthetic financial ledger records for unusual invoices or split-threshold anomalies and provide a concise summary.'
                            );
                          }}
                          className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] text-slate-300 hover:text-cyan-200 hover:border-cyan-400/50"
                        >
                          Finance Check
                        </button>
                      </div>
                    </div>
                    <textarea
                      rows={3}
                      value={runtimeObjective}
                      onChange={(e) => setRuntimeObjective(e.target.value)}
                      className="w-full rounded-lg bg-slate-950 border border-slate-700 p-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                      placeholder="Describe an authorized task for the agent..."
                    />
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={runtimeRunning}
                      onClick={() => void handleRunRuntimeTask()}
                      className="flex-1 py-2 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50 font-medium flex items-center justify-center gap-1.5"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>{runtimeRunning ? 'Dispatching...' : 'Enqueue Real-Time Task'}</span>
                    </button>
                    {activeRuntimeTask &&
                      (activeRuntimeTask.status === 'PENDING' ||
                        activeRuntimeTask.status === 'QUEUED' ||
                        activeRuntimeTask.status === 'RUNNING' ||
                        activeRuntimeTask.status === 'WAITING_FOR_TOOL' ||
                        activeRuntimeTask.status === 'WAITING_FOR_APPROVAL' ||
                        activeRuntimeTask.status === 'AWAITING_INPUT') && (
                        <button
                          type="button"
                          onClick={() => void handleCancelRuntimeTask(activeRuntimeTask.taskId)}
                          className="py-2 px-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-300 hover:bg-rose-500/25 flex items-center gap-1"
                        >
                          <Square className="w-3 h-3" />
                          <span>Cancel</span>
                        </button>
                      )}
                    {activeRuntimeTask &&
                      (activeRuntimeTask.status === 'FAILED' ||
                        activeRuntimeTask.status === 'TIMED_OUT') && (
                        <button
                          type="button"
                          onClick={() => void handleRetryRuntimeTask(activeRuntimeTask.taskId)}
                          className="py-2 px-3 rounded-lg bg-amber-500/15 border border-amber-400/40 text-amber-200 hover:bg-amber-500/25 flex items-center gap-1"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>Retry</span>
                        </button>
                      )}
                  </div>

                  {runtimeError && (
                    <div className="p-2.5 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-[11px]">
                      {runtimeError}
                    </div>
                  )}

                  {activeRuntimeTask && (
                    <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tech text-[11px] text-cyan-300">
                          {activeRuntimeTask.taskId}
                        </span>
                        <span
                          className={`font-mono-tech text-[10px] uppercase ${
                            activeRuntimeTask.status === 'COMPLETED'
                              ? 'text-emerald-400'
                              : activeRuntimeTask.status === 'FAILED' ||
                                activeRuntimeTask.status === 'TIMED_OUT'
                              ? 'text-rose-400'
                              : 'text-amber-300'
                          }`}
                        >
                          {activeRuntimeTask.status}
                          {activeRuntimeTask.partialCompletion ? ' (PARTIAL)' : ''}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono-tech text-slate-400 tabular-nums">
                        Mode: {activeRuntimeTask.executionMode} · Steps: {activeRuntimeTask.stepsExecuted}/{activeRuntimeTask.maxSteps} · Tools: {activeRuntimeTask.toolCallsExecuted}
                        {typeof activeRuntimeTask.securityChecks.retrievedMemoryCount === 'number'
                          ? ` · Mem ${activeRuntimeTask.securityChecks.retrievedMemoryCount}`
                          : ''}
                        {typeof activeRuntimeTask.securityChecks.retrievedRagChunkCount === 'number'
                          ? ` · RAG ${activeRuntimeTask.securityChecks.retrievedRagChunkCount}`
                          : ''}
                        {activeRuntimeTask.correlationId ? ` · ${activeRuntimeTask.correlationId}` : ''}
                      </div>
                      {activeRuntimeTask.errorMessage && (
                        <p className="text-[11px] text-rose-300">
                          {activeRuntimeTask.errorCode ? `[${activeRuntimeTask.errorCode}] ` : ''}
                          {activeRuntimeTask.errorMessage}
                        </p>
                      )}
                      {activeRuntimeTask.toolInvocations.length > 0 && (
                        <div className="pt-1 space-y-1">
                          <p className="text-[10px] font-mono-tech text-cyan-400 uppercase">
                            Tool Gateway Invocations ({activeRuntimeTask.toolInvocations.length})
                          </p>
                          {activeRuntimeTask.toolInvocations.slice(0, 4).map((inv) => (
                            <div
                              key={inv.invocationId}
                              className="text-[10px] bg-slate-950/60 px-2 py-1 rounded border border-slate-800 flex items-center justify-between gap-2 font-mono-tech"
                            >
                              <span className="text-slate-200 truncate">{inv.toolId}</span>
                              <span
                                className={
                                  inv.status === 'ALLOWED'
                                    ? 'text-emerald-400 shrink-0'
                                    : inv.status === 'APPROVAL_REQUIRED'
                                    ? 'text-amber-300 shrink-0'
                                    : 'text-rose-400 shrink-0'
                                }
                              >
                                {inv.status}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                      {activeRuntimeTask.steps && activeRuntimeTask.steps.length > 0 && (
                        <div className="pt-1 space-y-1">
                          <p className="text-[10px] font-mono-tech text-cyan-400 uppercase">
                            Live Execution Trace ({activeRuntimeTask.steps.length})
                          </p>
                          <div className="space-y-1 max-h-36 overflow-y-auto pr-0.5">
                            {activeRuntimeTask.steps.slice(-6).map((st, idx) => (
                              <div
                                key={`${st.stepNumber}-${st.phase}-${idx}`}
                                className="text-[10px] bg-slate-950/75 px-2 py-1 rounded border border-slate-800 space-y-0.5"
                              >
                                <div className="flex items-center justify-between gap-2 font-mono-tech">
                                  <span className="text-slate-200 truncate">
                                    {st.phase.replace(/_/g, ' ')}
                                    {st.toolId ? ` · ${st.toolId}` : ''}
                                  </span>
                                  <span
                                    className={
                                      st.status === 'COMPLETED'
                                        ? 'text-emerald-400 shrink-0'
                                        : st.status === 'WAITING'
                                        ? 'text-amber-300 shrink-0'
                                        : 'text-rose-400 shrink-0'
                                    }
                                  >
                                    {st.status}
                                  </span>
                                </div>
                                <p className="text-[10px] text-slate-400 line-clamp-2">
                                  {st.summary}
                                </p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {activeRuntimeTask.subtaskSummaries.length > 0 && (
                        <div className="pt-1 space-y-1">
                          <p className="text-[10px] font-mono-tech text-cyan-400 uppercase">
                            Coordinator DAG Subtasks (Signed A2A)
                          </p>
                          {activeRuntimeTask.subtaskSummaries.map((sub) => (
                            <div
                              key={sub.subtaskId}
                              className="text-[11px] bg-slate-950/60 px-2 py-1.5 rounded border border-slate-800 space-y-0.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono-tech text-slate-200">
                                  {sub.stepId ? `${sub.stepId} · ` : ''}
                                  {sub.assignedAgentId}
                                </span>
                                <span
                                  className={`font-mono-tech text-[10px] ${
                                    sub.status === 'COMPLETED'
                                      ? 'text-emerald-400'
                                      : 'text-rose-400'
                                  }`}
                                >
                                  {sub.status}
                                </span>
                              </div>
                              {sub.dependsOn && sub.dependsOn.length > 0 && (
                                <p className="font-mono-tech text-[10px] text-slate-500">
                                  Depends on: {sub.dependsOn.join(', ')}
                                </p>
                              )}
                              <p className="font-mono-tech text-[10px] text-slate-400 truncate">
                                A2A: {sub.a2aVerified ? 'Verified' : 'Denied'}
                                {sub.a2aMessageId ? ` (${sub.a2aMessageId})` : ''}
                                {sub.resultMessageId ? ` → Reply ${sub.resultMessageId}` : ''}
                              </p>
                            </div>
                          ))}
                        </div>
                      )}
                      {activeRuntimeTask.result && (
                        <div className="space-y-1.5 pt-1 border-t border-slate-800">
                          <p className="text-slate-100 font-medium">
                            {activeRuntimeTask.result.summary}
                          </p>
                          <p className="text-[11px] text-slate-400">
                            {activeRuntimeTask.result.reasoningSummary}
                          </p>
                          {activeRuntimeTask.result.memoryUsageSummary && (
                            <div className="p-2 rounded-lg bg-slate-950/75 border border-slate-800 text-[10px] font-mono-tech text-slate-400 space-y-0.5 tabular-nums">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-cyan-300">Memory &amp; RAG Telemetry</span>
                                <span>{activeRuntimeTask.result.memoryUsageSummary.memoryPersistenceScope}</span>
                              </div>
                              <div>
                                Retrieved: {activeRuntimeTask.result.memoryUsageSummary.retrievedMemoryIds.length} mem ·{' '}
                                {activeRuntimeTask.result.memoryUsageSummary.retrievedRagDocIds.length} RAG doc(s) ·{' '}
                                {activeRuntimeTask.result.memoryUsageSummary.embeddingProvider}
                                {activeRuntimeTask.result.memoryUsageSummary.injectionBlockedCount > 0
                                  ? ` · Blocked ${activeRuntimeTask.result.memoryUsageSummary.injectionBlockedCount}`
                                  : ''}
                              </div>
                              {activeRuntimeTask.result.memoryUsageSummary.persistedMemoryId && (
                                <div className="text-emerald-300">
                                  Episodic Saved: {activeRuntimeTask.result.memoryUsageSummary.persistedMemoryId}
                                </div>
                              )}
                            </div>
                          )}
                          {activeRuntimeTask.result.citations && activeRuntimeTask.result.citations.length > 0 && (
                            <div className="space-y-1 pt-1">
                              <p className="text-[10px] font-mono-tech text-emerald-300 uppercase">
                                Verified RAG Citations ({activeRuntimeTask.result.citations.length})
                              </p>
                              {activeRuntimeTask.result.citations.slice(0, 4).map((cit) => (
                                <div
                                  key={cit.citationId}
                                  className="p-2 rounded-lg bg-slate-950/80 border border-emerald-500/25 text-[10px] space-y-0.5"
                                >
                                  <div className="flex items-center justify-between gap-2 font-mono-tech tabular-nums">
                                    <span className="text-emerald-300 truncate">
                                      {cit.title} (v{cit.version})
                                    </span>
                                    <span className="text-slate-400 shrink-0">
                                      {cit.classification} · {cit.similarityScore.toFixed(2)}
                                    </span>
                                  </div>
                                  <p className="text-slate-300 line-clamp-2">{cit.excerpt}</p>
                                  <p className="font-mono-tech text-slate-500 truncate">
                                    {cit.docId} · digest {cit.chunkDigest.slice(0, 12)}…
                                  </p>
                                </div>
                              ))}
                            </div>
                          )}
                          {activeRuntimeTask.result.findings.length > 0 && (
                            <div className="space-y-1">
                              {activeRuntimeTask.result.findings.slice(0, 4).map((f, idx) => (
                                <div
                                  key={idx}
                                  className="p-2 rounded-lg bg-slate-950/70 border border-slate-800 text-[11px]"
                                >
                                  <span className="font-mono-tech text-[10px] text-amber-300 mr-1.5">
                                    [{f.severity}]
                                  </span>
                                  <span className="text-slate-200 font-medium">{f.title}</span>
                                  <p className="text-slate-400 mt-0.5">{f.detail}</p>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {recentRuntimeTasks.length > 0 && (
                    <div className="pt-2 border-t border-slate-800 space-y-1.5">
                      <p className="text-[10px] font-mono-tech text-slate-400 uppercase">
                        Recent Tasks (Process-Local RAM)
                      </p>
                      {recentRuntimeTasks.slice(0, 5).map((t) => (
                        <button
                          key={t.taskId}
                          type="button"
                          onClick={() => setActiveRuntimeTask(t)}
                          className="w-full text-left p-2 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-slate-600 flex items-center justify-between gap-2"
                        >
                          <span className="font-mono-tech text-[11px] text-slate-300 truncate">
                            {t.agentId} · {t.objective.slice(0, 32)}
                          </span>
                          <span className="font-mono-tech text-[10px] text-cyan-300 shrink-0">
                            {t.status}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {runtimeTab === 'memory' && (
                <div className="flex-1 overflow-y-auto space-y-2.5 mt-3 pr-1 text-xs">
                  {/* Honest Memory Persistence Scope Banner */}
                  <div className="p-2.5 rounded-xl bg-slate-950/85 border border-slate-800 space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2 font-mono-tech tabular-nums">
                      <span className="text-cyan-300 font-semibold">
                        {memoryDiagnostics?.persistenceScope ?? 'PROCESS_LOCAL_RAM'}
                      </span>
                      <span className="text-slate-400">
                        {memoryDiagnostics
                          ? `${memoryDiagnostics.activeMemories} active · ${memoryDiagnostics.quarantinedMemories} quar`
                          : 'Loading...'}
                      </span>
                    </div>
                    <p className="text-[10px] text-slate-400 leading-relaxed">
                      {memoryDiagnostics?.disclaimer ??
                        'Agent memories are isolated by tenant, owner, and agent scope, and treated as non-authoritative context.'}
                    </p>
                    <div className="flex items-center gap-1.5 pt-1">
                      <button
                        type="button"
                        disabled={memoryBusy}
                        onClick={() => void handleRehydrateMemories()}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[10px] text-cyan-300 hover:border-cyan-400/50 disabled:opacity-50 whitespace-nowrap"
                      >
                        Rehydrate Firestore
                      </button>
                      <button
                        type="button"
                        disabled={memoryBusy}
                        onClick={() => void handlePurgeExpiredMemories()}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[10px] text-amber-300 hover:border-amber-400/50 disabled:opacity-50 whitespace-nowrap"
                      >
                        Purge Expired
                      </button>
                      <button
                        type="button"
                        disabled={memoryLoading}
                        onClick={() => void loadMemories()}
                        className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[10px] text-slate-300 hover:border-slate-500 ml-auto whitespace-nowrap"
                      >
                        {memoryLoading ? 'Loading...' : 'Refresh'}
                      </button>
                    </div>
                  </div>

                  {/* Category Filter + Search */}
                  <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950/80 border border-slate-800">
                    {(['ALL', 'WORKING', 'EPISODIC', 'SEMANTIC', 'PROCEDURAL'] as const).map(
                      (cat) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setMemoryCategoryFilter(cat)}
                          className={`px-2 py-1 rounded text-[10px] font-mono-tech whitespace-nowrap ${
                            memoryCategoryFilter === cat
                              ? 'bg-cyan-500/20 text-cyan-200'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {cat}
                        </button>
                      )
                    )}
                  </div>

                  <input
                    type="text"
                    value={memorySearchQuery}
                    onChange={(e) => setMemorySearchQuery(e.target.value)}
                    placeholder={`Filter ${runtimeAgentId} memories...`}
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  />

                  {/* Create Memory Form */}
                  <form
                    onSubmit={(e) => void handleCreateMemory(e)}
                    className="p-2.5 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2"
                  >
                    <p className="text-[10px] font-mono-tech text-slate-400 uppercase">
                      Store Governed Memory ({runtimeAgentId})
                    </p>
                    <input
                      type="text"
                      value={newMemTitle}
                      onChange={(e) => setNewMemTitle(e.target.value)}
                      placeholder="Memory title (e.g. Incident Runbook Summary)"
                      className="w-full rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                    />
                    <div className="grid grid-cols-3 gap-1.5">
                      <select
                        aria-label="Memory category"
                        value={newMemCategory}
                        onChange={(e) =>
                          setNewMemCategory(e.target.value as AgentMemoryCategoryOut)
                        }
                        className="rounded-lg bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10px] font-mono-tech text-slate-200"
                      >
                        <option value="SEMANTIC">SEMANTIC</option>
                        <option value="EPISODIC">EPISODIC</option>
                        <option value="WORKING">WORKING</option>
                        <option value="PROCEDURAL">PROCEDURAL</option>
                      </select>
                      <select
                        aria-label="Memory scope"
                        value={newMemScope}
                        onChange={(e) =>
                          setNewMemScope(
                            e.target.value as
                              | 'AGENT_PRIVATE'
                              | 'SHARED_PUBLIC'
                              | 'DELEGATED_SHARED'
                              | 'SESSION_EPHEMERAL'
                          )
                        }
                        className="rounded-lg bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10px] font-mono-tech text-slate-200"
                      >
                        <option value="AGENT_PRIVATE">PRIVATE</option>
                        <option value="SHARED_PUBLIC">SHARED</option>
                        <option value="DELEGATED_SHARED">DELEGATED</option>
                        <option value="SESSION_EPHEMERAL">SESSION</option>
                      </select>
                      <select
                        aria-label="Memory classification"
                        value={newMemClassification}
                        onChange={(e) =>
                          setNewMemClassification(e.target.value as ClassificationTier)
                        }
                        className="rounded-lg bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10px] font-mono-tech text-slate-200"
                      >
                        <option value="INTERNAL">INTERNAL</option>
                        <option value="PUBLIC">PUBLIC</option>
                        <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                      </select>
                    </div>
                    <textarea
                      rows={2}
                      value={newMemContent}
                      onChange={(e) => setNewMemContent(e.target.value)}
                      placeholder="Memory payload (DLP & poisoning firewall active)..."
                      className="w-full rounded-lg bg-slate-900 border border-slate-700 p-2 text-xs text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={memoryBusy}
                      className="w-full py-1.5 px-3 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50 text-[11px] font-medium whitespace-nowrap"
                    >
                      {memoryBusy ? 'Inspecting & Saving...' : 'Persist Governed Memory'}
                    </button>
                  </form>

                  {memoryError && (
                    <p className="p-2 rounded-lg bg-rose-950/50 border border-rose-500/40 text-rose-200 text-[11px]">
                      {memoryError}
                    </p>
                  )}
                  {memoryNotice && (
                    <p className="p-2 rounded-lg bg-emerald-950/40 border border-emerald-500/35 text-emerald-200 text-[11px]">
                      {memoryNotice}
                    </p>
                  )}

                  {/* Memory List */}
                  <div className="space-y-1.5">
                    {memories.length === 0 ? (
                      <p className="text-xs text-slate-500 py-4 text-center">
                        No persistent memories match {runtimeAgentId} and filter "{memoryCategoryFilter}".
                      </p>
                    ) : (
                      memories.map((mem) => (
                        <div
                          key={mem.memoryId}
                          className={`p-2.5 rounded-xl border space-y-1 text-[11px] ${
                            mem.poisoningDetected || mem.tamperDetected
                              ? 'bg-rose-950/30 border-rose-500/40'
                              : 'bg-slate-950/75 border-slate-800'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono-tech text-[10px] text-cyan-300 truncate">
                              {mem.category} · {mem.scope} · {mem.classification}
                            </span>
                            <div className="flex items-center gap-2 shrink-0">
                              <span
                                className={`font-mono-tech text-[10px] ${
                                  mem.status === 'ACTIVE' ? 'text-emerald-400' : 'text-rose-400'
                                }`}
                              >
                                {mem.status}
                              </span>
                              <button
                                type="button"
                                disabled={memoryBusy}
                                onClick={() => void handleDeleteMemory(mem.memoryId)}
                                className="text-[10px] font-mono-tech text-rose-300 hover:text-rose-200"
                              >
                                Delete
                              </button>
                            </div>
                          </div>
                          <p className="font-medium text-slate-100">{mem.title}</p>
                          <p className="text-[11px] text-slate-400 line-clamp-2">
                            {mem.sanitizedPreview}
                          </p>
                          <p className="font-mono-tech text-[10px] text-slate-500 tabular-nums">
                            {mem.memoryId} · {mem.persistenceScope} · Trust {mem.trustScore}%
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {runtimeTab === 'messages' && (
                <div className="flex-1 overflow-y-auto space-y-2 mt-3 pr-1 text-xs">
                  <p className="text-[10px] font-mono-tech text-slate-400 uppercase">
                    Signed Inter-Agent Messages (Ed25519 Verified)
                  </p>
                  {runtimeMessages.length === 0 ? (
                    <p className="text-xs text-slate-500 py-6 text-center">
                      No inter-agent A2A messages routed in this session yet. Run a Coordinator task to observe signed delegation.
                    </p>
                  ) : (
                    runtimeMessages.map((msg) => (
                      <div
                        key={msg.messageId}
                        className={`p-2.5 rounded-xl border space-y-1 text-[11px] ${
                          msg.decision === 'ALLOW'
                            ? 'bg-slate-950/75 border-slate-800'
                            : 'bg-rose-950/35 border-rose-500/40'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono-tech text-cyan-300">
                            {msg.senderAgentId} → {msg.recipientAgentId}
                          </span>
                          <span
                            className={`font-mono-tech text-[10px] uppercase ${
                              msg.decision === 'ALLOW'
                                ? 'text-emerald-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {msg.routingStatus}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech text-slate-400">
                          <span>{msg.messageType}</span>
                          <span>
                            Sig: {msg.signatureVerified ? 'VALID' : 'INVALID'}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-300 break-words">
                          {msg.reason}
                        </p>
                        {msg.oracleEvidenceId && (
                          <p className="font-mono-tech text-[10px] text-slate-500">
                            ORACLE: {msg.oracleEvidenceId} · {msg.correlationId}
                          </p>
                        )}
                      </div>
                    ))
                  )}
                </div>
              )}

              {runtimeTab === 'events' && (
                <div className="flex-1 overflow-y-auto space-y-2 mt-3 pr-1 text-xs">
                  <p className="text-[10px] font-mono-tech text-slate-400 uppercase">
                    Live Real-Time Event Stream (Deduplicated · Process-Local RAM)
                  </p>
                  {realtimeEvents.length === 0 ? (
                    <p className="text-xs text-slate-500 py-6 text-center">
                      Waiting for real backend events over /ws/agent-runtime...
                    </p>
                  ) : (
                    <VirtualList
                      items={realtimeEvents}
                      itemHeight={88}
                      containerHeight={420}
                      maxHeightClassName="max-h-[420px] overflow-y-auto"
                      threshold={30}
                      className="space-y-2 pr-1"
                      ariaLabel="Live agent runtime events"
                      getKey={(ev) => ev.eventId}
                      renderItem={(ev) => {
                        const isSecurity =
                          ev.eventType === 'security.event' ||
                          ev.eventType === 'agent.message.rejected';
                        return (
                          <div
                            className={`p-2.5 rounded-xl border space-y-1 text-[11px] ${
                              isSecurity
                                ? 'bg-rose-950/35 border-rose-500/40'
                                : 'bg-slate-950/75 border-slate-800'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`font-mono-tech text-[11px] ${
                                  isSecurity ? 'text-rose-300' : 'text-cyan-300'
                                }`}
                              >
                                #{ev.sequence} · {ev.eventType}
                              </span>
                              <span className="font-mono-tech text-[10px] text-slate-500">
                                {ev.agentId ?? 'SYSTEM'}
                              </span>
                            </div>
                            {ev.taskId && (
                              <p className="font-mono-tech text-[10px] text-slate-400">
                                Task: {ev.taskId} · {ev.correlationId}
                              </p>
                            )}
                            <p className="text-[11px] text-slate-300 break-words">
                              {typeof ev.payload.summary === 'string'
                                ? ev.payload.summary
                                : typeof ev.payload.reason === 'string'
                                ? ev.payload.reason
                                : typeof ev.payload.errorMessage === 'string'
                                ? ev.payload.errorMessage
                                : JSON.stringify(ev.payload).slice(0, 180)}
                            </p>
                          </div>
                        );
                      }}
                    />
                  )}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
});
