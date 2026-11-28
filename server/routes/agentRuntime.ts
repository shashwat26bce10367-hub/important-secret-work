import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  authenticateOperator,
  extractBearerToken,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { ROLE_PERMISSIONS, type EnterpriseRole } from '../security/rbac.ts';
import { redactSecrets } from '../security/secretsSanitizer.ts';
import { AgentMemoryService } from '../services/agentMemory/agentMemoryService.ts';
import type { AgentMemoryCategory } from '../services/agentMemory/memoryTypes.ts';
import {
  AgentMemoryCategorySchema,
  AgentMemoryCreateBodySchema,
  AgentMemorySearchBodySchema,
  AgentMemoryUpdateBodySchema,
} from '../services/agentMemory/memoryValidation.ts';
import { isRuntimeAgentId } from '../services/agentRuntime/agentPromptRegistry.ts';
import type { RealtimeViewerIdentity } from '../services/agentRuntime/agentRealtimeEventBus.ts';
import {
  AgentRuntimeService,
  AgentRuntimeValidationError,
} from '../services/agentRuntime/agentRuntimeService.ts';
import { AutonomousAgentScheduler } from '../services/agentRuntime/autonomousAgentScheduler.ts';
import type {
  AgentRuntimeActorContext,
  AgentTaskStatus,
} from '../services/agentRuntime/agentRuntimeTypes.ts';
import { AuditService } from '../services/auditService.ts';
import { SecureToolRegistry } from '../services/aiSecurity/secureToolRegistry.ts';
import { RagService } from '../services/secureRag/ragService.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  AgentRuntimeAutonomousControlSchema,
  AgentRuntimeCancelTaskSchema,
  AgentRuntimeCreateTaskSchema,
  AgentRuntimePresenceControlSchema,
  AgentRuntimeRetryTaskSchema,
  AgentRuntimeStartTaskSchema,
  AgentRuntimeVerifyEnvelopeSchema,
  AgentTaskStatusSchema,
  PhaseCRagIngestSchema,
  PhaseCRagSearchSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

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
  const ownKeys = Object.getOwnPropertyNames(value);
  for (const key of ownKeys) {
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

function extractValidatedTenantId(req: AuthenticatedRequest): string {
  const rawHeader =
    typeof req.headers['x-tenant-id'] === 'string'
      ? req.headers['x-tenant-id'].trim()
      : '';
  if (rawHeader && /^[a-zA-Z0-9._-]{2,64}$/.test(rawHeader)) {
    return rawHeader;
  }
  return 'default-tenant';
}

function getActorContext(req: AuthenticatedRequest): AgentRuntimeActorContext {
  const op = req.operator;
  const role: EnterpriseRole = op?.rbacRole ?? 'VIEWER';
  const actor = op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator';
  const actorKey = op?.uid || op?.email || op?.actorLabel || actor;
  const permissions = Array.from(ROLE_PERMISSIONS[role] ?? []) as string[];
  const tenantId = extractValidatedTenantId(req);
  const firebaseIdToken =
    op?.authMethod === 'firebase_id_token' ? extractBearerToken(req) : null;
  return {
    actor,
    actorKey,
    actorRole: role,
    permissions,
    tenantId,
    firebaseIdToken,
  };
}

function getViewerIdentity(req: AuthenticatedRequest): RealtimeViewerIdentity {
  const ctx = getActorContext(req);
  return {
    actorKey: ctx.actorKey,
    rbacRole: (req.operator?.rbacRole ?? 'VIEWER') as EnterpriseRole,
  };
}

export function createAgentRuntimeRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 300,
    keyPrefix: 'agent-runtime-read',
  });

  const executeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'agent-runtime-exec',
  });

  // Prototype pollution guard across POST and PATCH bodies
  router.use((req, res, next) => {
    if (
      (req.method === 'POST' || req.method === 'PATCH') &&
      req.body &&
      typeof req.body === 'object'
    ) {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Rejected forbidden prototype key '${protoKey}' in request body.`,
        });
        return;
      }
    }
    next();
  });

  // ---------------------------------------------------------------------------
  // 1. POST /api/v1/agent-runtime/tasks
  // ---------------------------------------------------------------------------
  router.post(
    '/tasks',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const d = parseBody(AgentRuntimeCreateTaskSchema, req, res);
      if (!d) return;
      const agentId = (d.agent_id ?? d.agentId)!;
      try {
        const task = await AgentRuntimeService.createTask(
          store,
          {
            agentId,
            objective: d.objective,
            taskCategory: d.task_category ?? d.taskCategory,
            context: d.context ?? null,
            model: d.model,
            timeoutMs: d.timeout_ms ?? d.timeoutMs,
            maxSteps: d.max_steps ?? d.maxSteps,
            maxRetries: d.max_retries ?? d.maxRetries,
            idempotencyKey: d.idempotency_key ?? d.idempotencyKey ?? null,
            autoStart: Boolean(d.auto_start ?? d.autoStart),
            enqueueAsync: Boolean(d.enqueue_async ?? d.enqueueAsync),
            approvalId: d.approval_id ?? d.approvalId ?? null,
            allowCoordinatorDelegation:
              d.allow_coordinator_delegation ?? d.allowCoordinatorDelegation,
          },
          getActorContext(req)
        );
        res.status(201).json({ task });
      } catch (err) {
        if (err instanceof AgentRuntimeValidationError) {
          res.status(err.statusCode).json({ detail: err.message, code: err.code });
          return;
        }
        res.status(500).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Failed to create agent task.'
          ),
        });
      }
    })
  );

  // ---------------------------------------------------------------------------
  // 2. POST /api/v1/agent-runtime/tasks/:taskId/start
  // ---------------------------------------------------------------------------
  router.post(
    '/tasks/:taskId/start',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const taskId = String(req.params.taskId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(taskId)) {
        res.status(400).json({ detail: 'Invalid taskId format.' });
        return;
      }
      if (!req.body || typeof req.body !== 'object') {
        req.body = {};
      }
      const d = parseBody(AgentRuntimeStartTaskSchema, req, res);
      if (!d) return;
      try {
        const task = await AgentRuntimeService.startTask(
          store,
          taskId,
          getActorContext(req),
          {
            rawContext: d.context ?? null,
            timeoutMs: d.timeout_ms ?? d.timeoutMs,
            approvalId: d.approval_id ?? d.approvalId ?? null,
            allowCoordinatorDelegation:
              d.allow_coordinator_delegation ?? d.allowCoordinatorDelegation,
          }
        );
        res.status(200).json({ task });
      } catch (err) {
        if (err instanceof AgentRuntimeValidationError) {
          res.status(err.statusCode).json({ detail: err.message, code: err.code });
          return;
        }
        res.status(500).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Failed to start agent task.'
          ),
        });
      }
    })
  );

  // ---------------------------------------------------------------------------
  // 2b. POST /api/v1/agent-runtime/tasks/:taskId/retry
  // ---------------------------------------------------------------------------
  router.post(
    '/tasks/:taskId/retry',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const taskId = String(req.params.taskId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(taskId)) {
        res.status(400).json({ detail: 'Invalid taskId format.' });
        return;
      }
      if (!req.body || typeof req.body !== 'object') {
        req.body = {};
      }
      const d = parseBody(AgentRuntimeRetryTaskSchema, req, res);
      if (!d) return;
      try {
        const task = await AgentRuntimeService.retryTask(
          store,
          taskId,
          getActorContext(req),
          {
            rawContext: d.context ?? null,
            timeoutMs: d.timeout_ms ?? d.timeoutMs,
            enqueueAsync: Boolean(d.enqueue_async ?? d.enqueueAsync),
          }
        );
        res.status(200).json({ task });
      } catch (err) {
        if (err instanceof AgentRuntimeValidationError) {
          res.status(err.statusCode).json({ detail: err.message, code: err.code });
          return;
        }
        res.status(500).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Failed to retry agent task.'
          ),
        });
      }
    })
  );

  // ---------------------------------------------------------------------------
  // 3. POST /api/v1/agent-runtime/tasks/:taskId/cancel
  // ---------------------------------------------------------------------------
  router.post(
    '/tasks/:taskId/cancel',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:cancel'),
    (req: AuthenticatedRequest, res) => {
      const taskId = String(req.params.taskId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(taskId)) {
        res.status(400).json({ detail: 'Invalid taskId format.' });
        return;
      }
      if (!req.body || typeof req.body !== 'object') {
        req.body = {};
      }
      const parsed = parseBody(AgentRuntimeCancelTaskSchema, req, res);
      if (!parsed) return;
      const reason = parsed.reason ?? 'Cancelled by authenticated operator.';
      const result = AgentRuntimeService.cancelTask(
        store,
        taskId,
        reason,
        getActorContext(req)
      );
      if (!result.ok) {
        res.status(result.statusCode).json({ detail: result.error });
        return;
      }
      res.status(200).json({ task: result.task });
    }
  );

  // ---------------------------------------------------------------------------
  // 4. GET /api/v1/agent-runtime/tasks
  // ---------------------------------------------------------------------------
  router.get(
    '/tasks',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      const rawAgentId =
        typeof req.query.agent_id === 'string'
          ? req.query.agent_id.trim()
          : typeof req.query.agentId === 'string'
          ? req.query.agentId.trim()
          : undefined;
      if (rawAgentId && !SAFE_ID_PATTERN.test(rawAgentId)) {
        res.status(400).json({ detail: 'Invalid agent_id query parameter.' });
        return;
      }

      const rawStatus =
        typeof req.query.status === 'string'
          ? req.query.status.trim().toUpperCase()
          : undefined;
      let status: AgentTaskStatus | undefined;
      if (rawStatus) {
        const stParsed = AgentTaskStatusSchema.safeParse(rawStatus);
        if (!stParsed.success) {
          res.status(400).json({ detail: `Invalid task status filter '${rawStatus}'.` });
          return;
        }
        status = stParsed.data;
      }

      const rawParent =
        typeof req.query.parent_task_id === 'string'
          ? req.query.parent_task_id.trim()
          : typeof req.query.parentTaskId === 'string'
          ? req.query.parentTaskId.trim()
          : undefined;
      if (rawParent && !SAFE_ID_PATTERN.test(rawParent)) {
        res.status(400).json({ detail: 'Invalid parent_task_id query parameter.' });
        return;
      }

      const rawLimit = Number(req.query.limit ?? 50);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 50;

      const tasks = AgentRuntimeService.listTasksForViewer(
        store,
        getViewerIdentity(req),
        {
          agentId: rawAgentId,
          status,
          parentTaskId: rawParent,
          limit,
        }
      );

      res.status(200).json({
        persistenceScope: 'PROCESS_LOCAL_RAM',
        total: tasks.length,
        tasks,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 5. GET /api/v1/agent-runtime/tasks/:taskId
  // ---------------------------------------------------------------------------
  router.get(
    '/tasks/:taskId',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      const taskId = String(req.params.taskId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(taskId)) {
        res.status(400).json({ detail: 'Invalid taskId format.' });
        return;
      }
      const access = AgentRuntimeService.getTaskForViewer(
        store,
        taskId,
        getViewerIdentity(req)
      );
      if (!access.ok) {
        res.status(access.statusCode).json({ detail: access.error });
        return;
      }
      res.status(200).json({ task: access.task });
    }
  );

  // ---------------------------------------------------------------------------
  // 6. GET /api/v1/agent-runtime/agents
  // ---------------------------------------------------------------------------
  router.get(
    '/agents',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (_req, res) => {
      const agents = AgentRuntimeService.listAgents(store);
      res.status(200).json({
        persistenceScope: 'PROCESS_LOCAL_RAM',
        total: agents.length,
        agents,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 7. GET /api/v1/agent-runtime/agents/:agentId/status
  // ---------------------------------------------------------------------------
  router.get(
    '/agents/:agentId/status',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req, res) => {
      const agentId = String(req.params.agentId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(agentId)) {
        res.status(400).json({ detail: 'Invalid agentId format.' });
        return;
      }
      const status = AgentRuntimeService.getAgentStatus(store, agentId);
      if (!status) {
        res.status(404).json({
          detail: `Phase A/B runtime agent '${agentId}' not found.`,
        });
        return;
      }
      res.status(200).json({ agent: status });
    }
  );

  // ---------------------------------------------------------------------------
  // 8. POST /api/v1/agent-runtime/agents/:agentId/presence (Admin control)
  // ---------------------------------------------------------------------------
  router.post(
    '/agents/:agentId/presence',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:admin'),
    (req: AuthenticatedRequest, res) => {
      const agentId = String(req.params.agentId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(agentId) || !isRuntimeAgentId(agentId)) {
        res.status(404).json({ detail: `Runtime agent '${agentId}' not found.` });
        return;
      }
      const parsed = parseBody(AgentRuntimePresenceControlSchema, req, res);
      if (!parsed) return;

      const presence =
        parsed.action === 'DISCONNECT'
          ? AgentRuntimeService.disconnectAgent(
              store,
              agentId,
              parsed.reason ?? 'Disconnected by security administrator.'
            )
          : AgentRuntimeService.reconnectAgent(
              store,
              agentId,
              parsed.reason ?? 'Reconnected by security administrator.'
            );

      res.status(200).json({ presence });
    }
  );

  // ---------------------------------------------------------------------------
  // 9. GET /api/v1/agent-runtime/events
  // ---------------------------------------------------------------------------
  router.get(
    '/events',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      const rawTaskId =
        typeof req.query.task_id === 'string'
          ? req.query.task_id.trim()
          : typeof req.query.taskId === 'string'
          ? req.query.taskId.trim()
          : undefined;
      if (rawTaskId && !SAFE_ID_PATTERN.test(rawTaskId)) {
        res.status(400).json({ detail: 'Invalid task_id query parameter.' });
        return;
      }

      const rawAgentId =
        typeof req.query.agent_id === 'string'
          ? req.query.agent_id.trim()
          : typeof req.query.agentId === 'string'
          ? req.query.agentId.trim()
          : undefined;
      if (rawAgentId && !SAFE_ID_PATTERN.test(rawAgentId)) {
        res.status(400).json({ detail: 'Invalid agent_id query parameter.' });
        return;
      }

      const rawSince = Number(
        req.query.since_sequence ?? req.query.sinceSequence ?? 0
      );
      const sinceSequence =
        Number.isFinite(rawSince) && rawSince >= 0 ? Math.trunc(rawSince) : 0;

      const rawLimit = Number(req.query.limit ?? 100);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 100;

      const events = AgentRuntimeService.listEventsForViewer(
        store,
        getViewerIdentity(req),
        {
          taskId: rawTaskId ?? null,
          agentId: rawAgentId ?? null,
          sinceSequence,
          limit,
        }
      );

      res.status(200).json({
        persistenceScope: 'PROCESS_LOCAL_RAM',
        sequence: store.agentRealtimeEventSequence,
        total: events.length,
        events,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 10. GET /api/v1/agent-runtime/messages
  // ---------------------------------------------------------------------------
  router.get(
    '/messages',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      const rawTaskId =
        typeof req.query.task_id === 'string'
          ? req.query.task_id.trim()
          : typeof req.query.taskId === 'string'
          ? req.query.taskId.trim()
          : undefined;
      if (rawTaskId && !SAFE_ID_PATTERN.test(rawTaskId)) {
        res.status(400).json({ detail: 'Invalid task_id query parameter.' });
        return;
      }

      const rawAgentId =
        typeof req.query.agent_id === 'string'
          ? req.query.agent_id.trim()
          : typeof req.query.agentId === 'string'
          ? req.query.agentId.trim()
          : undefined;
      if (rawAgentId && !SAFE_ID_PATTERN.test(rawAgentId)) {
        res.status(400).json({ detail: 'Invalid agent_id query parameter.' });
        return;
      }

      const rawLimit = Number(req.query.limit ?? 80);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 80;

      const messages = AgentRuntimeService.listMessagesForViewer(
        store,
        getViewerIdentity(req),
        {
          taskId: rawTaskId ?? null,
          agentId: rawAgentId ?? null,
          limit,
        }
      );

      res.status(200).json({
        persistenceScope: 'PROCESS_LOCAL_RAM',
        total: messages.length,
        messages,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 11. POST /api/v1/agent-runtime/messages/verify-route (Stage 7C verified A2A)
  // ---------------------------------------------------------------------------
  router.post(
    '/messages/verify-route',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const parsed = parseBody(AgentRuntimeVerifyEnvelopeSchema, req, res);
      if (!parsed) return;
      try {
        const result = await AgentRuntimeService.verifyAndRouteEnvelope(
          store,
          parsed.envelope,
          getActorContext(req),
          {
            taskId: parsed.task_id ?? null,
            rootTaskId: parsed.root_task_id ?? null,
          }
        );
        const { ownerActorKey: _owner, ...publicRecord } = result.record;
        res.status(result.delivered ? 200 : 403).json({
          delivered: result.delivered,
          message: publicRecord,
          reason: result.reason,
        });
      } catch (err) {
        res.status(500).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Failed to verify and route A2A envelope.'
          ),
        });
      }
    })
  );

  // ---------------------------------------------------------------------------
  // 12. GET /api/v1/agent-runtime/queue
  // ---------------------------------------------------------------------------
  router.get(
    '/queue',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (_req, res) => {
      const queue = AgentRuntimeService.getQueueSnapshot(store);
      res.status(200).json({ queue });
    }
  );

  // ---------------------------------------------------------------------------
  // 12b. GET & POST /api/v1/agent-runtime/autonomous
  // ---------------------------------------------------------------------------
  router.get(
    '/autonomous',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (_req, res) => {
      const autonomous = AutonomousAgentScheduler.getStatus(store);
      res.status(200).json({ autonomous });
    }
  );

  router.post(
    '/autonomous',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const parsed = parseBody(AgentRuntimeAutonomousControlSchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);

      if (parsed.action === 'START') {
        const autonomous = AutonomousAgentScheduler.start(store, {
          intervalMs: parsed.interval_ms,
          allowTestMode: process.env.VITEST === 'true',
        });
        if (store.auditRecordingAvailable) {
          AuditService.recordAuditEvent(store, {
            request_id: `AUTO-START-${Date.now()}`,
            event_type: 'AGENT_AUTONOMOUS_SCHEDULER_STARTED',
            agent_id: 'AGT-COORD-001',
            agent_name: 'Autonomous Runtime Scheduler',
            resource_name: 'AGENT_RUNTIME_TASK',
            decision: autonomous.enabled ? 'ALLOW' : 'DENY',
            severity: 'INFO',
            policy_id: 'PHASE-B-AUTONOMOUS-RUNTIME',
            summary: `Autonomous Gemini task loop ${
              autonomous.enabled ? 'started' : 'unavailable'
            } by ${actorCtx.actor}.`,
            payload: {
              interval_ms: autonomous.intervalMs,
              provider_readiness: autonomous.providerReadiness,
            },
          });
        }
        res.status(autonomous.enabled ? 200 : 503).json({
          autonomous,
          detail: autonomous.enabled
            ? 'Autonomous Gemini agent work loop active.'
            : autonomous.lastError ?? 'Gemini runtime provider unavailable.',
        });
        return;
      }

      if (parsed.action === 'PAUSE') {
        const autonomous = AutonomousAgentScheduler.pause(store, parsed.reason);
        if (store.auditRecordingAvailable) {
          AuditService.recordAuditEvent(store, {
            request_id: `AUTO-PAUSE-${Date.now()}`,
            event_type: 'AGENT_AUTONOMOUS_SCHEDULER_PAUSED',
            agent_id: 'AGT-COORD-001',
            agent_name: 'Autonomous Runtime Scheduler',
            resource_name: 'AGENT_RUNTIME_TASK',
            decision: 'ALLOW',
            severity: 'INFO',
            policy_id: 'PHASE-B-AUTONOMOUS-RUNTIME',
            summary: `Autonomous Gemini task loop paused by ${actorCtx.actor}.`,
            payload: { reason: parsed.reason ?? 'Paused by operator' },
          });
        }
        res.status(200).json({
          autonomous,
          detail: 'Autonomous Gemini agent work loop paused.',
        });
        return;
      }

      const result = await AutonomousAgentScheduler.runNextRoutineTaskNow(store, {
        agentId: parsed.agent_id,
      });
      if (!result.dispatched && result.status.providerExecutionMode === 'UNAVAILABLE') {
        res.status(503).json({
          autonomous: result.status,
          task: null,
          dispatched: false,
          detail: result.reason,
        });
        return;
      }
      res.status(result.dispatched ? 201 : 200).json({
        autonomous: result.status,
        task: result.task,
        dispatched: result.dispatched,
        detail: result.reason,
      });
    })
  );

  // ===========================================================================
  // PHASE C: PERSISTENT AGENT MEMORY, SECURE RAG & INTELLIGENT TOOL CATALOG
  // ===========================================================================

  // ---------------------------------------------------------------------------
  // 13. GET /api/v1/agent-runtime/memory
  // ---------------------------------------------------------------------------
  router.get(
    '/memory',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const actorCtx = getActorContext(req);
      const rawAgentId =
        typeof req.query.agent_id === 'string'
          ? req.query.agent_id.trim()
          : typeof req.query.agentId === 'string'
          ? req.query.agentId.trim()
          : undefined;
      if (rawAgentId && !SAFE_ID_PATTERN.test(rawAgentId)) {
        res.status(400).json({ detail: 'Invalid agent_id query parameter.' });
        return;
      }

      let category: AgentMemoryCategory | undefined;
      if (typeof req.query.category === 'string' && req.query.category.trim()) {
        const parsedCat = AgentMemoryCategorySchema.safeParse(
          req.query.category.trim().toUpperCase()
        );
        if (!parsedCat.success) {
          res.status(400).json({ detail: 'Invalid memory category filter.' });
          return;
        }
        category = parsedCat.data;
      }

      const rawLimit = Number(req.query.limit ?? 30);
      const limit = Number.isFinite(rawLimit)
        ? Math.min(Math.max(Math.trunc(rawLimit), 1), 60)
        : 30;
      const includeExpired =
        req.query.include_expired === 'true' || req.query.includeExpired === 'true';
      const query =
        typeof req.query.query === 'string' ? req.query.query.trim().slice(0, 300) : undefined;

      const memActor = {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
        firebaseIdToken: actorCtx.firebaseIdToken ?? null,
      };

      const result = AgentMemoryService.listMemories(store, memActor, {
        agentId: rawAgentId,
        category,
        query,
        includeExpired,
        limit,
      });
      if (!result.allowed) {
        res.status(503).json({
          detail: result.reason ?? 'Memory subsystem unavailable.',
          code: 'MEMORY_SUBSYSTEM_UNAVAILABLE',
        });
        return;
      }
      const diagnostics = AgentMemoryService.getDiagnostics(store, memActor);
      res.status(200).json({
        diagnostics,
        total: result.memories.length,
        blockedCount: result.blockedCount,
        memories: result.memories,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 14. POST /api/v1/agent-runtime/memory
  // ---------------------------------------------------------------------------
  router.post(
    '/memory',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const parsed = parseBody(AgentMemoryCreateBodySchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);
      const agentId = (parsed.agent_id ?? parsed.agentId)!;
      const result = await AgentMemoryService.createMemory(
        store,
        {
          agentId,
          category: parsed.category,
          scope: parsed.scope,
          sourceType: parsed.source_type ?? parsed.sourceType,
          sourceRef: parsed.source_ref,
          sourceProvenance: parsed.source_provenance,
          classification: parsed.classification,
          sensitivity: parsed.sensitivity,
          namespace: parsed.namespace,
          title: parsed.title,
          content: parsed.content,
          summary: parsed.summary,
          taskId: parsed.task_id ?? parsed.taskId ?? null,
          correlationId: parsed.correlation_id ?? parsed.correlationId ?? null,
          ttlMinutes: parsed.ttl_minutes ?? parsed.ttlMinutes ?? null,
          retentionDays: parsed.retention_days ?? parsed.retentionDays ?? null,
          writeNonce: parsed.write_nonce,
          delegationIdRequired: parsed.delegation_id_required,
          persistToFirestore: parsed.persist_to_firestore,
          isSyntheticDemo: parsed.is_synthetic_demo,
        },
        {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
          firebaseIdToken: actorCtx.firebaseIdToken ?? null,
        }
      );

      res.status(result.statusCode).json({
        ok: result.ok,
        decision: result.decision,
        detail: result.reason,
        violationCode: result.violationCode,
        memory: result.memory,
        auditRecordId: result.auditRecordId,
        oracleEvidenceId: result.oracleEvidenceId,
        persistedToFirestore: result.persistedToFirestore,
        persistenceScope: result.persistenceScope,
      });
    })
  );

  // ---------------------------------------------------------------------------
  // 15. POST /api/v1/agent-runtime/memory/search
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/search',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const parsed = parseBody(AgentMemorySearchBodySchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);
      const memActor = {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
        firebaseIdToken: actorCtx.firebaseIdToken ?? null,
      };
      const agentId = parsed.agent_id ?? parsed.agentId;
      if (agentId) {
        const retrieved = AgentMemoryService.retrieveForTask(store, {
          agentId,
          query: parsed.query ?? '',
          actor: memActor,
          limit: parsed.limit,
          maxSummaryChars: parsed.max_summary_chars,
        });
        if (!retrieved.allowed) {
          res.status(503).json({
            detail: retrieved.blockedReasons[0] ?? 'Memory subsystem unavailable.',
          });
          return;
        }
        res.status(200).json({
          total: retrieved.memories.length,
          blockedCount: retrieved.blockedCount,
          blockedReasons: retrieved.blockedReasons,
          memories: retrieved.memories,
          diagnostics: AgentMemoryService.getDiagnostics(store, memActor),
        });
        return;
      }

      const listed = AgentMemoryService.listMemories(store, memActor, {
        query: parsed.query,
        category: parsed.category,
        includeExpired: parsed.include_expired,
        includeRevoked: parsed.include_revoked,
        limit: parsed.limit,
      });
      if (!listed.allowed) {
        res.status(503).json({ detail: listed.reason ?? 'Memory subsystem unavailable.' });
        return;
      }
      res.status(200).json({
        total: listed.memories.length,
        blockedCount: listed.blockedCount,
        blockedReasons: [],
        memories: listed.memories,
        diagnostics: AgentMemoryService.getDiagnostics(store, memActor),
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 16. PATCH /api/v1/agent-runtime/memory/:memoryId
  // ---------------------------------------------------------------------------
  router.patch(
    '/memory/:memoryId',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const memoryId = String(req.params.memoryId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(memoryId)) {
        res.status(400).json({ detail: 'Invalid memoryId format.' });
        return;
      }
      const parsed = parseBody(AgentMemoryUpdateBodySchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);
      const result = await AgentMemoryService.updateMemory(
        store,
        memoryId,
        {
          content: parsed.content,
          reason: parsed.reason,
          title: parsed.title,
          summary: parsed.summary,
          sensitivity: parsed.sensitivity,
          ttlMinutes: parsed.ttl_minutes ?? null,
          persistToFirestore: parsed.persist_to_firestore,
        },
        {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
          firebaseIdToken: actorCtx.firebaseIdToken ?? null,
        }
      );
      res.status(result.statusCode).json({
        ok: result.ok,
        decision: result.decision,
        detail: result.reason,
        violationCode: result.violationCode,
        memory: result.memory,
        auditRecordId: result.auditRecordId,
        oracleEvidenceId: result.oracleEvidenceId,
        persistedToFirestore: result.persistedToFirestore,
        persistenceScope: result.persistenceScope,
      });
    })
  );

  // ---------------------------------------------------------------------------
  // 17. DELETE /api/v1/agent-runtime/memory/:memoryId
  // ---------------------------------------------------------------------------
  router.delete(
    '/memory/:memoryId',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const memoryId = String(req.params.memoryId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(memoryId)) {
        res.status(400).json({ detail: 'Invalid memoryId format.' });
        return;
      }
      const actorCtx = getActorContext(req);
      const result = await AgentMemoryService.deleteMemory(store, memoryId, {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
        firebaseIdToken: actorCtx.firebaseIdToken ?? null,
      });
      res.status(result.statusCode).json({
        ok: result.ok,
        decision: result.decision,
        detail: result.reason,
        violationCode: result.violationCode,
        auditRecordId: result.auditRecordId,
        oracleEvidenceId: result.oracleEvidenceId,
      });
    })
  );

  // ---------------------------------------------------------------------------
  // 18. POST /api/v1/agent-runtime/memory/purge-expired
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/purge-expired',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:admin'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const actorCtx = getActorContext(req);
      try {
        const result = AgentMemoryService.purgeExpired(store, {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
        });
        res.status(200).json(result);
      } catch (err) {
        res.status(503).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Memory purge failed.'
          ),
        });
      }
    }
  );

  // ---------------------------------------------------------------------------
  // 19. POST /api/v1/agent-runtime/memory/rehydrate
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/rehydrate',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const actorCtx = getActorContext(req);
      try {
        const result = await AgentMemoryService.rehydrateMemories(store, {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
          firebaseIdToken: actorCtx.firebaseIdToken ?? null,
        });
        res.status(result.ok ? 200 : 400).json(result);
      } catch (err) {
        res.status(502).json({
          detail: redactSecrets(
            err instanceof Error ? err.message : 'Memory rehydration failed.'
          ),
        });
      }
    })
  );

  // ---------------------------------------------------------------------------
  // 20. GET /api/v1/agent-runtime/rag/status
  // ---------------------------------------------------------------------------
  router.get(
    '/rag/status',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const actorCtx = getActorContext(req);
      const status = RagService.getStatus(store, {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
      });
      res.status(200).json({ status });
    }
  );

  // ---------------------------------------------------------------------------
  // 21. GET /api/v1/agent-runtime/rag/documents
  // ---------------------------------------------------------------------------
  router.get(
    '/rag/documents',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const actorCtx = getActorContext(req);
      const includeOutdated =
        req.query.include_outdated === 'true' || req.query.includeOutdated === 'true';
      const includeDeleted =
        req.query.include_deleted === 'true' || req.query.includeDeleted === 'true';
      const ragActor = {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
      };
      const documents = RagService.listDocuments(store, ragActor, {
        includeOutdated,
        includeDeleted,
      });
      const status = RagService.getStatus(store, ragActor);
      res.status(200).json({
        status,
        total: documents.length,
        documents,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 22. POST /api/v1/agent-runtime/rag/documents
  // ---------------------------------------------------------------------------
  router.post(
    '/rag/documents',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const parsed = parseBody(PhaseCRagIngestSchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);
      const result = await RagService.ingestDocument(
        store,
        {
          title: parsed.title,
          content: parsed.content,
          format: parsed.format,
          sourceOrigin: parsed.source_origin ?? parsed.sourceOrigin,
          ownerAgentId: parsed.owner_agent_id ?? parsed.ownerAgentId,
          logicalDocKey: parsed.logical_doc_key ?? parsed.logicalDocKey,
          classification: parsed.classification,
          permittedRoles: parsed.permitted_roles ?? parsed.permittedRoles,
          permittedAgentIds:
            parsed.permitted_agent_ids ?? parsed.permittedAgentIds,
          chunkSize: parsed.chunk_size ?? parsed.chunkSize,
          chunkOverlap: parsed.chunk_overlap ?? parsed.chunkOverlap,
          metadata: parsed.metadata
            ? Object.fromEntries(
                Object.entries(parsed.metadata).map(([k, v]) => [
                  k,
                  typeof v === 'string' ? v : JSON.stringify(v),
                ])
              )
            : undefined,
          isSyntheticDemo: parsed.is_synthetic_demo,
        },
        {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
        }
      );

      res.status(result.statusCode).json({
        ok: result.ok,
        decision: result.decision,
        detail: result.reason,
        duplicateOfDocId: result.duplicateOfDocId,
        document: result.document,
        embeddingProvider: result.embeddingProvider,
        auditRecordId: result.auditRecordId,
        oracleEvidenceId: result.oracleEvidenceId,
        phantomIncidentId: result.phantomIncidentId,
        proofLoopDigest: result.proofLoopDigest,
      });
    })
  );

  // ---------------------------------------------------------------------------
  // 23. POST /api/v1/agent-runtime/rag/search
  // ---------------------------------------------------------------------------
  router.post(
    '/rag/search',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const parsed = parseBody(PhaseCRagSearchSchema, req, res);
      if (!parsed) return;
      const actorCtx = getActorContext(req);
      const agentId = parsed.agent_id ?? parsed.agentId ?? 'AGT-RES-001';
      const result = await RagService.searchKnowledge(
        store,
        {
          agentId,
          query: parsed.query,
          topK: parsed.top_k ?? parsed.topK,
          docFilterIds: parsed.doc_filter_ids ?? parsed.docFilterIds,
          includeClassifications:
            parsed.include_classifications ?? parsed.includeClassifications,
          delegationId: parsed.delegation_id ?? parsed.delegationId ?? null,
        },
        {
          actor: actorCtx.actor,
          actorKey: actorCtx.actorKey,
          actorRole: actorCtx.actorRole,
          tenantId: actorCtx.tenantId ?? 'default-tenant',
        }
      );

      const status =
        !result.ok && result.hits.length === 0 && result.blockedItems.length === 0
          ? 403
          : 200;
      res.status(status).json(result);
    })
  );

  // ---------------------------------------------------------------------------
  // 24. DELETE /api/v1/agent-runtime/rag/documents/:docId
  // ---------------------------------------------------------------------------
  router.delete(
    '/rag/documents/:docId',
    authenticateOperator,
    executeLimiter,
    requirePermission('agent_runtime:execute'),
    (req: AuthenticatedRequest, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const docId = String(req.params.docId ?? '').trim();
      if (!SAFE_ID_PATTERN.test(docId)) {
        res.status(400).json({ detail: 'Invalid docId format.' });
        return;
      }
      const actorCtx = getActorContext(req);
      const result = RagService.deleteDocument(store, docId, {
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorRole: actorCtx.actorRole,
        tenantId: actorCtx.tenantId ?? 'default-tenant',
      });
      res.status(result.statusCode).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 25. GET /api/v1/agent-runtime/tools (Phase C Tool Catalog & Executions)
  // ---------------------------------------------------------------------------
  router.get(
    '/tools',
    authenticateOperator,
    readLimiter,
    requirePermission('agent_runtime:read'),
    (_req, res) => {
      AgentRuntimeService.ensureInitialized(store);
      const tools = SecureToolRegistry.listTools(store);
      res.status(200).json({
        total: tools.length,
        readOnlyCount: tools.filter((t) => t.is_read_only).length,
        stateChangingCount: tools.filter((t) => !t.is_read_only).length,
        tools,
        recentExecutions: store.toolGatewayExecutions.slice(0, 25),
        pendingApprovals: store.toolGatewayApprovals
          .filter((a) => a.status === 'PENDING')
          .slice(0, 20),
      });
    }
  );

  return router;
}
