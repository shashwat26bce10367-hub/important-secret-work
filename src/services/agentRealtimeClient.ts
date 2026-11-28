import type {
  AgentRealtimeEventOut,
  AgentRuntimeStatusOut,
  AgentTaskQueueSnapshotOut,
} from '../types/api';

export type RealtimeConnectionStatus =
  | 'DISCONNECTED'
  | 'CONNECTING'
  | 'AUTHENTICATING'
  | 'CONNECTED'
  | 'RECONNECTING'
  | 'AUTH_ERROR';

export interface AgentRealtimeClientCallbacks {
  onStatusChange?: (status: RealtimeConnectionStatus, detail?: string | null) => void;
  onEvent?: (event: AgentRealtimeEventOut) => void;
  onSnapshot?: (snapshot: {
    agents?: AgentRuntimeStatusOut[];
    queue?: AgentTaskQueueSnapshotOut;
    sequence?: number;
  }) => void;
  onError?: (code: string, message: string) => void;
}

const MAX_SEEN_EVENT_IDS = 500;
const HEARTBEAT_INTERVAL_MS = 20_000;
const BASE_RECONNECT_MS = 1_000;
const MAX_RECONNECT_MS = 15_000;

export function resolveAgentRealtimeWsUrl(apiBaseUrl: string): string {
  if (typeof window === 'undefined') {
    return 'ws://localhost:3000/ws/agent-runtime';
  }
  const trimmed = (apiBaseUrl || '').trim();
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    try {
      const url = new URL(trimmed);
      const protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${protocol}//${url.host}/ws/agent-runtime`;
    } catch {
      // Fallback to current window origin
    }
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws/agent-runtime`;
}

/**
 * Authenticated browser WebSocket client for TRUSTFABRIC NEXUS Phase B.
 * - Never places tokens in WebSocket URLs (uses first-frame `{ type: 'auth', token }`).
 * - Handles exponential backoff reconnection with `sinceSequence` catch-up.
 * - Deduplicates events by `eventId` across replays and reconnects.
 * - Cleans up all timers and socket listeners on `disconnect()`.
 */
export class AgentRealtimeClient {
  private readonly wsUrl: string;
  private readonly token: string;
  private readonly callbacks: AgentRealtimeClientCallbacks;

  private ws: WebSocket | null = null;
  private status: RealtimeConnectionStatus = 'DISCONNECTED';
  private closedByCaller = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private lastSequence = 0;
  private seenEventIds: Set<string> = new Set();
  private seenEventOrder: string[] = [];

  constructor(
    apiBaseUrl: string,
    token: string,
    callbacks: AgentRealtimeClientCallbacks
  ) {
    this.wsUrl = resolveAgentRealtimeWsUrl(apiBaseUrl);
    this.token = token;
    this.callbacks = callbacks;
  }

  connect(): void {
    if (this.closedByCaller) return;
    if (
      this.ws &&
      (this.ws.readyState === WebSocket.OPEN ||
        this.ws.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    this.setStatus(
      this.reconnectAttempts > 0 ? 'RECONNECTING' : 'CONNECTING',
      null
    );

    let socket: WebSocket;
    try {
      socket = new WebSocket(this.wsUrl);
    } catch (err) {
      this.setStatus(
        'DISCONNECTED',
        err instanceof Error ? err.message : 'Unable to open WebSocket connection.'
      );
      this.scheduleReconnect();
      return;
    }

    this.ws = socket;

    socket.onopen = () => {
      if (this.closedByCaller || this.ws !== socket) {
        socket.close(1000, 'Client closed');
        return;
      }
      this.setStatus('AUTHENTICATING', null);
      // First-frame authentication (never sends token in URL query string)
      this.sendFrame({
        type: 'auth',
        token: this.token,
        ...(this.lastSequence > 0 ? { sinceSequence: this.lastSequence } : {}),
      });
    };

    socket.onmessage = (msgEvent) => {
      if (this.closedByCaller || this.ws !== socket) return;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(String(msgEvent.data)) as Record<string, unknown>;
      } catch {
        return;
      }

      const type = parsed.type;
      if (type === 'auth.ok') {
        this.reconnectAttempts = 0;
        if (typeof parsed.sequence === 'number' && parsed.sequence > this.lastSequence) {
          this.lastSequence = parsed.sequence;
        }
        this.setStatus('CONNECTED', null);
        this.startHeartbeat();
        this.callbacks.onSnapshot?.({
          agents: Array.isArray(parsed.agents)
            ? (parsed.agents as AgentRuntimeStatusOut[])
            : undefined,
          queue:
            parsed.queue && typeof parsed.queue === 'object'
              ? (parsed.queue as AgentTaskQueueSnapshotOut)
              : undefined,
          sequence: typeof parsed.sequence === 'number' ? parsed.sequence : undefined,
        });
        return;
      }

      if (type === 'event' && parsed.event && typeof parsed.event === 'object') {
        this.handleIncomingEvent(parsed.event as AgentRealtimeEventOut);
        return;
      }

      if (type === 'sync.replay') {
        if (typeof parsed.sequence === 'number' && parsed.sequence > this.lastSequence) {
          this.lastSequence = parsed.sequence;
        }
        if (Array.isArray(parsed.events)) {
          for (const ev of parsed.events) {
            if (ev && typeof ev === 'object') {
              this.handleIncomingEvent(ev as AgentRealtimeEventOut);
            }
          }
        }
        if (parsed.agents || parsed.queue) {
          this.callbacks.onSnapshot?.({
            agents: Array.isArray(parsed.agents)
              ? (parsed.agents as AgentRuntimeStatusOut[])
              : undefined,
            queue:
              parsed.queue && typeof parsed.queue === 'object'
                ? (parsed.queue as AgentTaskQueueSnapshotOut)
                : undefined,
            sequence:
              typeof parsed.sequence === 'number' ? parsed.sequence : undefined,
          });
        }
        return;
      }

      if (type === 'error') {
        const code = typeof parsed.code === 'string' ? parsed.code : 'WS_ERROR';
        const message =
          typeof parsed.message === 'string'
            ? parsed.message
            : 'Real-time channel error.';
        if (code === 'UNAUTHORIZED' || code === 'FORBIDDEN' || code === 'AUTH_TIMEOUT') {
          this.setStatus('AUTH_ERROR', message);
          this.closedByCaller = true;
        }
        this.callbacks.onError?.(code, message);
      }
    };

    socket.onerror = () => {
      // onclose handles reconnect / cleanup
    };

    socket.onclose = (ev) => {
      this.stopHeartbeat();
      if (this.ws === socket) {
        this.ws = null;
      }
      if (this.closedByCaller) {
        if (this.status !== 'AUTH_ERROR') {
          this.setStatus('DISCONNECTED', null);
        }
        return;
      }
      // Do not auto-reconnect on auth / permission failures
      if (ev.code === 4001 || ev.code === 4003) {
        this.setStatus('AUTH_ERROR', ev.reason || 'WebSocket authentication rejected.');
        return;
      }
      this.setStatus('RECONNECTING', ev.reason || 'Connection interrupted.');
      this.scheduleReconnect();
    };
  }

  requestSync(): void {
    if (this.status !== 'CONNECTED') return;
    this.sendFrame({
      type: 'sync',
      sinceSequence: this.lastSequence,
    });
  }

  disconnect(): void {
    this.closedByCaller = true;
    this.stopHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      try {
        if (
          sock.readyState === WebSocket.OPEN ||
          sock.readyState === WebSocket.CONNECTING
        ) {
          sock.close(1000, 'Client disconnected');
        }
      } catch {
        // ignore
      }
    }
    this.setStatus('DISCONNECTED', null);
  }

  private handleIncomingEvent(ev: AgentRealtimeEventOut): void {
    if (!ev.eventId || this.seenEventIds.has(ev.eventId)) {
      return;
    }
    this.seenEventIds.add(ev.eventId);
    this.seenEventOrder.push(ev.eventId);
    if (this.seenEventOrder.length > MAX_SEEN_EVENT_IDS) {
      const oldest = this.seenEventOrder.shift();
      if (oldest) this.seenEventIds.delete(oldest);
    }
    if (typeof ev.sequence === 'number' && ev.sequence > this.lastSequence) {
      this.lastSequence = ev.sequence;
    }
    this.callbacks.onEvent?.(ev);
  }

  private sendFrame(payload: Record<string, unknown>): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(payload));
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.sendFrame({ type: 'ping' });
      }
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private scheduleReconnect(): void {
    if (this.closedByCaller || this.reconnectTimer) return;
    const delay = Math.min(
      BASE_RECONNECT_MS * Math.pow(2, this.reconnectAttempts),
      MAX_RECONNECT_MS
    );
    this.reconnectAttempts += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }

  private setStatus(status: RealtimeConnectionStatus, detail?: string | null): void {
    this.status = status;
    this.callbacks.onStatusChange?.(status, detail);
  }
}
