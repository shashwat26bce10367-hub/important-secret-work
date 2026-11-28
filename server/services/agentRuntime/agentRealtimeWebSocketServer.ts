import type { IncomingMessage, Server as HttpServer } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer, type RawData } from 'ws';
import { z } from 'zod';
import { getConfig, isProductionEnvironment } from '../../config.ts';
import {
  authenticateOperatorCredentials,
  type AuthenticatedOperator,
} from '../../security/auth.ts';
import { securityLog } from '../../security/logger.ts';
import {
  isPrincipalSessionRevoked,
  registerSessionRevocationListener,
} from '../../security/mfaEnforcement.ts';
import {
  hasPermission,
  ROLE_PERMISSIONS,
  type EnterpriseRole,
} from '../../security/rbac.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import { SecurityTelemetryService } from '../../security/securityTelemetryService.ts';
import type { TrustFabricStore } from '../../store.ts';
import { SAFE_ID_PATTERN } from '../../validation.ts';
import {
  AgentRealtimeEventBus,
  canViewerAccessRealtimeEvent,
  serializeEventForClient,
  type RealtimeViewerIdentity,
} from './agentRealtimeEventBus.ts';
import {
  AgentRuntimeService,
  AgentRuntimeValidationError,
} from './agentRuntimeService.ts';
import { AgentTaskRegistry } from './agentTaskRegistry.ts';
import type {
  AgentRealtimeEvent,
  AgentRuntimeActorContext,
} from './agentRuntimeTypes.ts';

export const AGENT_RUNTIME_WS_PATH = '/ws/agent-runtime';

const PROTO_POLLUTION_KEYS = ['__proto__', 'constructor', 'prototype'] as const;

function findOwnProtoKey(value: unknown, depth = 0): string | null {
  if (depth > 6 || !value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findOwnProtoKey(item, depth + 1);
      if (found) return found;
    }
    return null;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if ((PROTO_POLLUTION_KEYS as readonly string[]).includes(key)) {
      return key;
    }
    const found = findOwnProtoKey(
      (value as Record<string, unknown>)[key],
      depth + 1
    );
    if (found) return found;
  }
  return null;
}

const WsAuthFrameSchema = z
  .object({
    type: z.literal('auth'),
    token: z.string().min(4).max(8192).optional(),
    adminKey: z.string().min(4).max(512).optional(),
    sinceSequence: z.number().int().min(0).optional(),
  })
  .strict();

const WsPingFrameSchema = z
  .object({
    type: z.literal('ping'),
  })
  .strict();

const WsSubscribeFrameSchema = z
  .object({
    type: z.literal('subscribe'),
    taskId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    sinceSequence: z.number().int().min(0).optional(),
  })
  .strict();

const WsUnsubscribeFrameSchema = z
  .object({
    type: z.literal('unsubscribe'),
    taskId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
  })
  .strict();

const WsSyncFrameSchema = z
  .object({
    type: z.literal('sync'),
    sinceSequence: z.number().int().min(0).optional(),
    taskId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
  })
  .strict();

const WsTaskSubmitFrameSchema = z
  .object({
    type: z.literal('task.submit'),
    agentId: z.enum([
      'AGT-RES-001',
      'AGT-SEC-001',
      'AGT-FIN-001',
      'AGT-OPS-001',
      'AGT-COORD-001',
    ]),
    objective: z.string().trim().min(4).max(4000),
    taskCategory: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    context: z.record(z.string(), z.unknown()).nullable().optional(),
    model: z.string().trim().min(3).max(80).optional(),
    timeoutMs: z.number().int().min(250).max(90_000).optional(),
    maxSteps: z.number().int().min(1).max(6).optional(),
    maxRetries: z.number().int().min(0).max(2).optional(),
    idempotencyKey: z.string().trim().min(3).max(120).optional(),
    allowCoordinatorDelegation: z.boolean().optional(),
  })
  .strict();

const WsTaskCancelFrameSchema = z
  .object({
    type: z.literal('task.cancel'),
    taskId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN),
    reason: z.string().trim().min(3).max(300).optional(),
  })
  .strict();

const WsInboundFrameSchema = z.discriminatedUnion('type', [
  WsAuthFrameSchema,
  WsPingFrameSchema,
  WsSubscribeFrameSchema,
  WsUnsubscribeFrameSchema,
  WsSyncFrameSchema,
  WsTaskSubmitFrameSchema,
  WsTaskCancelFrameSchema,
]);

export interface AgentRealtimeWebSocketOptions {
  maxConnections?: number;
  maxConnectionsPerUser?: number;
  maxPayloadBytes?: number;
  authTimeoutMs?: number;
  heartbeatIntervalMs?: number;
  rateLimitWindowMs?: number;
  rateLimitMaxMessages?: number;
}

interface ClientConnectionState {
  ws: WebSocket;
  authenticated: boolean;
  operator: AuthenticatedOperator | null;
  viewer: RealtimeViewerIdentity | null;
  actorContext: AgentRuntimeActorContext | null;
  isAlive: boolean;
  authTimer: ReturnType<typeof setTimeout> | null;
  subscribedTaskIds: Set<string>;
  subscribedAgentIds: Set<string>;
  receiveAllAuthorized: boolean;
  msgTimestamps: number[];
  rateViolations: number;
}

export interface AgentRealtimeWebSocketHandle {
  readonly path: string;
  getConnectionCount(): number;
  shutdown(reason?: string): Promise<void>;
}

function buildActorContextFromOperator(
  op: AuthenticatedOperator
): AgentRuntimeActorContext {
  const role: EnterpriseRole = op.rbacRole;
  const actor = op.actorLabel || op.email || op.uid || 'trustfabric-operator';
  const actorKey = op.uid || op.email || op.actorLabel || actor;
  const permissions = Array.from(ROLE_PERMISSIONS[role] ?? []) as string[];
  return {
    actor,
    actorKey,
    actorRole: role,
    permissions,
  };
}

function sendJson(ws: WebSocket, payload: Record<string, unknown>): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function rejectHttpUpgrade(
  socket: Duplex,
  statusCode: number,
  statusText: string,
  detail: string
): void {
  const body = JSON.stringify({ detail });
  socket.write(
    `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
      'Content-Type: application/json; charset=utf-8\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      'Connection: close\r\n\r\n' +
      body
  );
  socket.destroy();
}

export function attachAgentRealtimeWebSocketServer(
  httpServer: HttpServer,
  store: TrustFabricStore,
  options?: AgentRealtimeWebSocketOptions
): AgentRealtimeWebSocketHandle {
  const maxConnections = options?.maxConnections ?? 100;
  const maxConnectionsPerUser = options?.maxConnectionsPerUser ?? 5;
  const maxPayloadBytes = options?.maxPayloadBytes ?? 16 * 1024;
  const authTimeoutMs = options?.authTimeoutMs ?? 5_000;
  const heartbeatIntervalMs = options?.heartbeatIntervalMs ?? 25_000;
  const rateLimitWindowMs = options?.rateLimitWindowMs ?? 10_000;
  const rateLimitMaxMessages = options?.rateLimitMaxMessages ?? 30;

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: maxPayloadBytes,
  });

  const clients = new Set<ClientConnectionState>();
  const userConnectionCounts = new Map<string, number>();

  const incrementUserCount = (actorKey: string): boolean => {
    const current = userConnectionCounts.get(actorKey) ?? 0;
    if (current >= maxConnectionsPerUser) {
      return false;
    }
    userConnectionCounts.set(actorKey, current + 1);
    return true;
  };

  const decrementUserCount = (actorKey: string): void => {
    const current = userConnectionCounts.get(actorKey) ?? 0;
    if (current <= 1) {
      userConnectionCounts.delete(actorKey);
    } else {
      userConnectionCounts.set(actorKey, current - 1);
    }
  };

  const matchesClientFilter = (
    client: ClientConnectionState,
    event: AgentRealtimeEvent
  ): boolean => {
    if (client.receiveAllAuthorized) return true;
    if (
      event.taskId &&
      (client.subscribedTaskIds.has(event.taskId) ||
        (event.rootTaskId && client.subscribedTaskIds.has(event.rootTaskId)))
    ) {
      return true;
    }
    if (event.agentId && client.subscribedAgentIds.has(event.agentId)) {
      return true;
    }
    return false;
  };

  // Subscribe to process-local real-time event bus and push authorized events to matching sockets
  const unsubscribeBus = AgentRealtimeEventBus.subscribe(store, (event) => {
    for (const client of clients) {
      if (!client.authenticated || !client.viewer) continue;
      if (client.ws.readyState !== WebSocket.OPEN) continue;
      if (!canViewerAccessRealtimeEvent(client.viewer, event)) continue;
      if (!matchesClientFilter(client, event)) continue;
      sendJson(client.ws, {
        type: 'event',
        event: serializeEventForClient(event),
      });
    }
  });

  const isClientSessionInvalid = async (
    client: ClientConnectionState
  ): Promise<string | null> => {
    if (!client.authenticated || !client.operator) return null;
    if (
      client.operator.sessionExpiresAt &&
      Date.parse(client.operator.sessionExpiresAt) <= Date.now()
    ) {
      return 'Session expired; re-authentication required.';
    }
    const revoked = await isPrincipalSessionRevoked(
      client.operator.uid,
      client.operator.issuedAtSeconds ?? null
    );
    if (revoked) {
      return 'Session has been revoked by a security administrator.';
    }
    return null;
  };

  // Heartbeat keep-alive, stale connection eviction & revoked-session enforcement
  const heartbeatTimer = setInterval(() => {
    for (const client of clients) {
      void isClientSessionInvalid(client)
        .then((invalidReason) => {
          if (invalidReason) {
            sendJson(client.ws, {
              type: 'error',
              code: 'SESSION_REVOKED',
              message: invalidReason,
            });
            client.ws.close(4001, 'Session revoked or expired');
            return;
          }
          if (!client.isAlive) {
            client.ws.terminate();
            return;
          }
          client.isAlive = false;
          try {
            client.ws.ping();
          } catch {
            client.ws.terminate();
          }
        })
        .catch(() => {
          try {
            client.ws.terminate();
          } catch {
            // ignore close/terminate errors during failed heartbeat check
          }
        });
    }
  }, heartbeatIntervalMs);
  if (typeof heartbeatTimer.unref === 'function') {
    heartbeatTimer.unref();
  }

  // Immediate push-based WebSocket termination when an operator's session or role is revoked
  const unsubscribeRevocation = registerSessionRevocationListener((revokedUid, reason) => {
    for (const client of clients) {
      if (client.authenticated && client.operator?.uid === revokedUid) {
        sendJson(client.ws, {
          type: 'error',
          code: 'SESSION_REVOKED',
          message: `Session revoked immediately: ${reason}`,
        });
        try {
          client.ws.close(4001, 'Session revoked immediately');
        } catch {
          client.ws.terminate();
        }
      }
    }
  });

  const finalizeClientAuth = (
    client: ClientConnectionState,
    operator: AuthenticatedOperator,
    sinceSequence?: number
  ): boolean => {
    if (!hasPermission(operator.rbacRole, 'agent_runtime:read')) {
      sendJson(client.ws, {
        type: 'error',
        code: 'FORBIDDEN',
        message: `Role '${operator.rbacRole}' lacks required 'agent_runtime:read' permission.`,
      });
      client.ws.close(4003, 'Forbidden');
      return false;
    }

    const actorContext = buildActorContextFromOperator(operator);
    if (!incrementUserCount(actorContext.actorKey)) {
      sendJson(client.ws, {
        type: 'error',
        code: 'TOO_MANY_CONNECTIONS',
        message: `Maximum concurrent WebSocket connections per user (${maxConnectionsPerUser}) exceeded.`,
      });
      client.ws.close(4029, 'Too many connections');
      return false;
    }

    if (client.authTimer) {
      clearTimeout(client.authTimer);
      client.authTimer = null;
    }

    client.authenticated = true;
    client.operator = operator;
    client.actorContext = actorContext;
    client.viewer = {
      actorKey: actorContext.actorKey,
      rbacRole: operator.rbacRole,
    };

    const agents = AgentRuntimeService.listAgents(store);
    const queue = AgentRuntimeService.getQueueSnapshot(store);

    sendJson(client.ws, {
      type: 'auth.ok',
      actor: actorContext.actor,
      role: operator.rbacRole,
      sequence: store.agentRealtimeEventSequence,
      persistenceScope: 'PROCESS_LOCAL_RAM',
      agents,
      queue,
    });

    if (typeof sinceSequence === 'number' && sinceSequence >= 0) {
      const missed = AgentRealtimeEventBus.listEventsForViewer(store, client.viewer, {
        sinceSequence,
        limit: 150,
      });
      if (missed.length > 0) {
        sendJson(client.ws, {
          type: 'sync.replay',
          sinceSequence,
          events: missed,
        });
      }
    }
    return true;
  };

  const handleClientMessage = async (
    client: ClientConnectionState,
    raw: RawData
  ): Promise<void> => {
    const invalidReason = await isClientSessionInvalid(client);
    if (invalidReason) {
      sendJson(client.ws, {
        type: 'error',
        code: 'SESSION_REVOKED',
        message: invalidReason,
      });
      client.ws.close(4001, 'Session revoked or expired');
      return;
    }

    // Sliding-window per-connection rate limiting
    const now = Date.now();
    client.msgTimestamps = client.msgTimestamps.filter(
      (ts) => now - ts < rateLimitWindowMs
    );
    if (client.msgTimestamps.length >= rateLimitMaxMessages) {
      client.rateViolations += 1;
      SecurityTelemetryService.record({
        category: 'RATE_LIMIT_VIOLATION',
        severity: 'MEDIUM',
        source_module: 'AGENT_REALTIME_WS',
        actor: client.actorContext?.actor ?? 'unauthenticated-ws',
        decision: 'DENY',
        summary: `WebSocket per-connection rate limit exceeded (${client.rateViolations} violation(s)).`,
      });
      sendJson(client.ws, {
        type: 'error',
        code: 'RATE_LIMITED',
        message: `WebSocket rate limit (${rateLimitMaxMessages} messages per ${rateLimitWindowMs}ms) exceeded.`,
      });
      if (client.rateViolations >= 3) {
        client.ws.close(4029, 'Rate limit exceeded');
      }
      return;
    }
    client.msgTimestamps.push(now);

    const text =
      typeof raw === 'string'
        ? raw
        : Buffer.isBuffer(raw)
        ? raw.toString('utf8')
        : Array.isArray(raw)
        ? Buffer.concat(raw).toString('utf8')
        : Buffer.from(raw).toString('utf8');

    if (Buffer.byteLength(text, 'utf8') > maxPayloadBytes) {
      sendJson(client.ws, {
        type: 'error',
        code: 'PAYLOAD_TOO_LARGE',
        message: `WebSocket message exceeds maximum allowed payload (${maxPayloadBytes} bytes).`,
      });
      client.ws.close(1009, 'Message too big');
      return;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(text);
    } catch {
      sendJson(client.ws, {
        type: 'error',
        code: 'INVALID_JSON',
        message: 'WebSocket frame must be valid JSON.',
      });
      return;
    }

    const protoKey = findOwnProtoKey(parsedJson);
    if (protoKey) {
      sendJson(client.ws, {
        type: 'error',
        code: 'INVALID_PAYLOAD',
        message: `Rejected forbidden prototype key '${protoKey}' in WebSocket payload.`,
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        ownerActorKey: client.viewer?.actorKey ?? null,
        payload: {
          category: 'WS_PROTOTYPE_POLLUTION_BLOCKED',
          severity: 'HIGH',
          forbiddenKey: protoKey,
        },
      });
      return;
    }

    const validated = WsInboundFrameSchema.safeParse(parsedJson);
    if (!validated.success) {
      const detail = validated.error.issues
        .slice(0, 4)
        .map((i) => `${i.path.join('.') || 'frame'}: ${i.message}`)
        .join('; ');
      sendJson(client.ws, {
        type: 'error',
        code: 'INVALID_PAYLOAD',
        message: `Invalid WebSocket frame schema: ${detail}`,
      });
      return;
    }

    const msg = validated.data;

    // Require authentication before any command other than 'auth'
    if (!client.authenticated) {
      if (msg.type !== 'auth') {
        sendJson(client.ws, {
          type: 'error',
          code: 'AUTH_REQUIRED',
          message: 'Authenticate with an { type: "auth", token } frame before sending commands.',
        });
        client.ws.close(4001, 'Authentication required');
        return;
      }

      const authRes = await authenticateOperatorCredentials({
        bearerToken: msg.token ?? null,
        xAdminKey: msg.adminKey ?? null,
      });
      if (!authRes.ok) {
        sendJson(client.ws, {
          type: 'error',
          code: 'UNAUTHORIZED',
          message: authRes.detail,
        });
        client.ws.close(4001, 'Unauthorized');
        return;
      }

      finalizeClientAuth(client, authRes.operator, msg.sinceSequence);
      return;
    }

    const viewer = client.viewer!;
    const actorContext = client.actorContext!;
    const operator = client.operator!;

    switch (msg.type) {
      case 'auth': {
        sendJson(client.ws, {
          type: 'auth.ok',
          actor: actorContext.actor,
          role: operator.rbacRole,
          sequence: store.agentRealtimeEventSequence,
          persistenceScope: 'PROCESS_LOCAL_RAM',
        });
        return;
      }

      case 'ping': {
        client.isAlive = true;
        sendJson(client.ws, {
          type: 'pong',
          timestamp: new Date().toISOString(),
          sequence: store.agentRealtimeEventSequence,
        });
        return;
      }

      case 'subscribe': {
        if (msg.taskId) {
          const task = AgentTaskRegistry.getTask(store, msg.taskId);
          if (!task) {
            sendJson(client.ws, {
              type: 'error',
              code: 'TASK_NOT_FOUND',
              message: `Task '${msg.taskId}' not found.`,
            });
            return;
          }
          if (!AgentTaskRegistry.canOperatorAccessTask(actorContext, task)) {
            sendJson(client.ws, {
              type: 'error',
              code: 'FORBIDDEN_SUBSCRIPTION',
              message: `Forbidden: operator '${actorContext.actor}' is not authorized to subscribe to task '${msg.taskId}'.`,
            });
            AgentRealtimeEventBus.emit(store, {
              eventType: 'security.event',
              taskId: task.taskId,
              rootTaskId: task.rootTaskId,
              agentId: task.agentId,
              correlationId: task.correlationId,
              ownerActorKey: task.requestedByActorKey,
              payload: {
                category: 'UNAUTHORIZED_WS_TASK_SUBSCRIPTION',
                severity: 'HIGH',
                attemptedByActor: actorContext.actor,
                attemptedByRole: operator.rbacRole,
                targetTaskId: msg.taskId,
              },
            });
            return;
          }
          client.receiveAllAuthorized = false;
          client.subscribedTaskIds.add(msg.taskId);
        }

        if (msg.agentId) {
          client.receiveAllAuthorized = false;
          client.subscribedAgentIds.add(msg.agentId);
        }

        if (!msg.taskId && !msg.agentId) {
          client.receiveAllAuthorized = true;
          client.subscribedTaskIds.clear();
          client.subscribedAgentIds.clear();
        }

        sendJson(client.ws, {
          type: 'subscribed',
          taskId: msg.taskId ?? null,
          agentId: msg.agentId ?? null,
          receiveAllAuthorized: client.receiveAllAuthorized,
          sequence: store.agentRealtimeEventSequence,
        });

        if (typeof msg.sinceSequence === 'number') {
          const missed = AgentRealtimeEventBus.listEventsForViewer(store, viewer, {
            taskId: msg.taskId ?? null,
            agentId: msg.agentId ?? null,
            sinceSequence: msg.sinceSequence,
            limit: 150,
          });
          if (missed.length > 0) {
            sendJson(client.ws, {
              type: 'sync.replay',
              sinceSequence: msg.sinceSequence,
              events: missed,
            });
          }
        }
        return;
      }

      case 'unsubscribe': {
        if (msg.taskId) {
          client.subscribedTaskIds.delete(msg.taskId);
        }
        if (msg.agentId) {
          client.subscribedAgentIds.delete(msg.agentId);
        }
        if (
          !msg.taskId &&
          !msg.agentId &&
          client.subscribedTaskIds.size === 0 &&
          client.subscribedAgentIds.size === 0
        ) {
          client.receiveAllAuthorized = true;
        }
        sendJson(client.ws, {
          type: 'unsubscribed',
          taskId: msg.taskId ?? null,
          agentId: msg.agentId ?? null,
        });
        return;
      }

      case 'sync': {
        if (msg.taskId) {
          const accessCheck = AgentRuntimeService.getTaskForViewer(
            store,
            msg.taskId,
            viewer
          );
          if (!accessCheck.ok) {
            sendJson(client.ws, {
              type: 'error',
              code:
                accessCheck.statusCode === 403
                  ? 'FORBIDDEN_SUBSCRIPTION'
                  : 'TASK_NOT_FOUND',
              message: accessCheck.error,
            });
            return;
          }
        }
        const events = AgentRealtimeEventBus.listEventsForViewer(store, viewer, {
          taskId: msg.taskId ?? null,
          agentId: msg.agentId ?? null,
          sinceSequence: msg.sinceSequence ?? 0,
          limit: 150,
        });
        sendJson(client.ws, {
          type: 'sync.replay',
          sinceSequence: msg.sinceSequence ?? 0,
          sequence: store.agentRealtimeEventSequence,
          events,
          agents: AgentRuntimeService.listAgents(store),
          queue: AgentRuntimeService.getQueueSnapshot(store),
        });
        return;
      }

      case 'task.submit': {
        if (!hasPermission(operator.rbacRole, 'agent_runtime:execute')) {
          sendJson(client.ws, {
            type: 'error',
            code: 'FORBIDDEN',
            message: `Role '${operator.rbacRole}' lacks required 'agent_runtime:execute' permission.`,
          });
          return;
        }
        try {
          const task = await AgentRuntimeService.createTask(
            store,
            {
              agentId: msg.agentId,
              objective: msg.objective,
              taskCategory: msg.taskCategory,
              context: msg.context ?? null,
              model: msg.model,
              timeoutMs: msg.timeoutMs,
              maxSteps: msg.maxSteps,
              maxRetries: msg.maxRetries,
              idempotencyKey: msg.idempotencyKey ?? null,
              enqueueAsync: true,
              allowCoordinatorDelegation: msg.allowCoordinatorDelegation,
            },
            actorContext
          );
          sendJson(client.ws, {
            type: 'task.submitted',
            task,
          });
        } catch (err) {
          if (err instanceof AgentRuntimeValidationError) {
            sendJson(client.ws, {
              type: 'error',
              code: err.code,
              message: err.message,
            });
            return;
          }
          sendJson(client.ws, {
            type: 'error',
            code: 'TASK_SUBMIT_FAILED',
            message: redactSecrets(
              err instanceof Error ? err.message : 'Failed to submit task.'
            ),
          });
        }
        return;
      }

      case 'task.cancel': {
        if (!hasPermission(operator.rbacRole, 'agent_runtime:cancel')) {
          sendJson(client.ws, {
            type: 'error',
            code: 'FORBIDDEN',
            message: `Role '${operator.rbacRole}' lacks required 'agent_runtime:cancel' permission.`,
          });
          return;
        }
        const cancelRes = AgentRuntimeService.cancelTask(
          store,
          msg.taskId,
          msg.reason ?? 'Cancelled via authenticated WebSocket operator channel.',
          actorContext
        );
        if (!cancelRes.ok) {
          sendJson(client.ws, {
            type: 'error',
            code: cancelRes.statusCode === 403 ? 'FORBIDDEN' : 'TASK_CANCEL_FAILED',
            message: cancelRes.error,
          });
          return;
        }
        sendJson(client.ws, {
          type: 'task.cancel.ack',
          task: cancelRes.task,
        });
        return;
      }
    }
  };

  const onUpgrade = (
    req: IncomingMessage,
    socket: Duplex,
    head: Buffer
  ): void => {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      return;
    }

    if (parsedUrl.pathname !== AGENT_RUNTIME_WS_PATH) {
      return;
    }

    // Origin validation against configured CORS allowlist (CSWSH defense)
    const rawOrigin = req.headers.origin;
    if (typeof rawOrigin === 'string' && rawOrigin.trim().length > 0) {
      const origin = rawOrigin.trim();
      const cfg = getConfig();
      let originAllowed = cfg.corsOrigins.includes(origin);
      if (!originAllowed) {
        try {
          const parsedOrigin = new URL(origin);
          const forwardedHostHeader = req.headers['x-forwarded-host'];
          const forwardedHost = (
            Array.isArray(forwardedHostHeader)
              ? forwardedHostHeader[0]
              : forwardedHostHeader || ''
          )
            .split(',')[0]
            ?.trim();
          if (
            (req.headers.host && parsedOrigin.host === req.headers.host) ||
            (forwardedHost && parsedOrigin.host === forwardedHost)
          ) {
            originAllowed = true;
          } else if (
            !isProductionEnvironment(cfg.env) &&
            (parsedOrigin.hostname === 'localhost' ||
              parsedOrigin.hostname === '127.0.0.1')
          ) {
            originAllowed = true;
          }
        } catch {
          originAllowed = false;
        }
      }
      if (!originAllowed) {
        SecurityTelemetryService.record({
          category: 'AUTH_EVENT',
          severity: 'HIGH',
          source_module: 'AGENT_REALTIME_WS',
          decision: 'DENY',
          summary: `Blocked cross-origin WebSocket upgrade from untrusted origin '${origin}'.`,
          metadata: { origin, path: AGENT_RUNTIME_WS_PATH },
        });
        rejectHttpUpgrade(
          socket,
          403,
          'Forbidden',
          'WebSocket Origin header is not in the trusted allowlist.'
        );
        return;
      }
    }

    // Security invariant: NEVER allow authentication tokens in URL query strings
    if (
      parsedUrl.searchParams.has('token') ||
      parsedUrl.searchParams.has('access_token') ||
      parsedUrl.searchParams.has('apiKey') ||
      parsedUrl.searchParams.has('adminKey')
    ) {
      rejectHttpUpgrade(
        socket,
        400,
        'Bad Request',
        'Authentication tokens in WebSocket query strings are prohibited. Use Authorization header or first-frame auth.'
      );
      return;
    }

    if (clients.size >= maxConnections) {
      rejectHttpUpgrade(
        socket,
        503,
        'Service Unavailable',
        `Maximum WebSocket connections (${maxConnections}) reached.`
      );
      return;
    }

    const authHeader = req.headers.authorization;
    const bearerToken =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : null;
    const rawAdminKey = req.headers['x-admin-key'];
    const xAdminKey =
      typeof rawAdminKey === 'string' && rawAdminKey.trim()
        ? rawAdminKey.trim()
        : null;

    const completeUpgrade = (preAuthOperator: AuthenticatedOperator | null) => {
      wss.handleUpgrade(req, socket, head, (ws) => {
        const client: ClientConnectionState = {
          ws,
          authenticated: false,
          operator: null,
          viewer: null,
          actorContext: null,
          isAlive: true,
          authTimer: null,
          subscribedTaskIds: new Set<string>(),
          subscribedAgentIds: new Set<string>(),
          receiveAllAuthorized: true,
          msgTimestamps: [],
          rateViolations: 0,
        };
        clients.add(client);

        ws.on('pong', () => {
          client.isAlive = true;
        });

        ws.on('close', () => {
          if (client.authTimer) {
            clearTimeout(client.authTimer);
            client.authTimer = null;
          }
          if (client.actorContext) {
            decrementUserCount(client.actorContext.actorKey);
          }
          clients.delete(client);
        });

        ws.on('error', () => {
          // Handled via close cleanup
        });

        ws.on('message', (data) => {
          void handleClientMessage(client, data).catch((err) => {
            securityLog('error', 'ws_agent_runtime_message_error', {
              error: err instanceof Error ? redactSecrets(err.message) : 'ws_error',
            });
            sendJson(ws, {
              type: 'error',
              code: 'INTERNAL_ERROR',
              message: 'Failed to process WebSocket frame.',
            });
          });
        });

        if (preAuthOperator) {
          finalizeClientAuth(client, preAuthOperator);
        } else {
          // Browser clients authenticate via first-frame { type: 'auth', token }
          sendJson(ws, {
            type: 'auth.required',
            timeoutMs: authTimeoutMs,
          });
          client.authTimer = setTimeout(() => {
            if (!client.authenticated && ws.readyState === WebSocket.OPEN) {
              sendJson(ws, {
                type: 'error',
                code: 'AUTH_TIMEOUT',
                message: 'Authentication frame timeout expired.',
              });
              ws.close(4001, 'Authentication timeout');
            }
          }, authTimeoutMs);
        }
      });
    };

    if (bearerToken || xAdminKey) {
      void authenticateOperatorCredentials({ bearerToken, xAdminKey })
        .then((res) => {
          if (!res.ok) {
            rejectHttpUpgrade(socket, 401, 'Unauthorized', res.detail);
            return;
          }
          if (!hasPermission(res.operator.rbacRole, 'agent_runtime:read')) {
            rejectHttpUpgrade(
              socket,
              403,
              'Forbidden',
              `Role '${res.operator.rbacRole}' lacks required 'agent_runtime:read' permission.`
            );
            return;
          }
          const actorContext = buildActorContextFromOperator(res.operator);
          if ((userConnectionCounts.get(actorContext.actorKey) ?? 0) >= maxConnectionsPerUser) {
            rejectHttpUpgrade(
              socket,
              429,
              'Too Many Requests',
              `Maximum concurrent WebSocket connections per user (${maxConnectionsPerUser}) exceeded.`
            );
            return;
          }
          completeUpgrade(res.operator);
        })
        .catch(() => {
          rejectHttpUpgrade(socket, 401, 'Unauthorized', 'Authentication failed.');
        });
    } else {
      completeUpgrade(null);
    }
  };

  httpServer.on('upgrade', onUpgrade);

  return {
    path: AGENT_RUNTIME_WS_PATH,
    getConnectionCount(): number {
      return clients.size;
    },
    async shutdown(reason = 'Server shutting down'): Promise<void> {
      clearInterval(heartbeatTimer);
      unsubscribeRevocation();
      unsubscribeBus();
      httpServer.off('upgrade', onUpgrade);

      for (const client of clients) {
        if (client.authTimer) {
          clearTimeout(client.authTimer);
          client.authTimer = null;
        }
        try {
          if (client.ws.readyState === WebSocket.OPEN) {
            client.ws.close(1001, reason);
          } else {
            client.ws.terminate();
          }
        } catch {
          // Best-effort cleanup
        }
      }
      clients.clear();
      userConnectionCounts.clear();

      await new Promise<void>((resolve) => {
        wss.close(() => resolve());
      });
    },
  };
}
