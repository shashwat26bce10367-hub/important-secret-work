import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { requirePrivilegedMfa } from '../security/mfaEnforcement.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  AgentCryptographicIdentityService,
  AgentIdentityNotFoundError,
  AgentKeyConflictError,
  AGENT_KEY_STORAGE_BOUNDARY,
  AGENT_KEY_STORAGE_DISCLAIMER,
} from '../services/aiSecurity/agentCryptographicIdentity.ts';
import {
  AgentDelegationError,
  AgentDelegationTrustService,
} from '../services/aiSecurity/agentDelegationTrust.ts';
import {
  AGENT_TRUST_SIMULATION_CATALOG,
  SecureAgentMessageRouter,
} from '../services/aiSecurity/secureAgentMessageRouter.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AgentMessageRoutingStatus,
  AgentTrustDecision,
} from '../types.ts';
import {
  AgentDelegationCreateSchema,
  AgentDelegationRevokeSchema,
  AgentKeyRevokeSchema,
  AgentKeyRotateSchema,
  AgentMessageSendSchema,
  AgentMessageVerifyRequestSchema,
  AgentTrustSimulateSchema,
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

function getOperatorActor(req: AuthenticatedRequest): {
  actorLabel: string;
  role: string;
} {
  const op = req.operator;
  return {
    actorLabel:
      op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator',
    role: op?.rbacRole ?? 'VIEWER',
  };
}

function parseBoundedInt(
  raw: unknown,
  fallback: number,
  min: number,
  max: number
): number {
  if (typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min) return fallback;
  return Math.min(n, max);
}

export function createAiSecurityAgentTrustRouter(
  store: TrustFabricStore
): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 240,
    keyPrefix: 'ai-agent-trust-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'ai-agent-trust-write',
  });

  // 1. GET /api/v1/ai-security/agent-trust/agents
  router.get(
    '/agents',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (_req, res) => {
      const agents =
        AgentCryptographicIdentityService.listAllAgentIdentities(store);
      res.json({
        stage: '7C',
        storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
        storage_boundary_disclaimer: AGENT_KEY_STORAGE_DISCLAIMER,
        total: agents.length,
        agents,
      });
    }
  );

  // 2. GET /api/v1/ai-security/agent-trust/agents/:agentId/identity
  router.get(
    '/agents/:agentId/identity',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res, next) => {
      const agentId = String(req.params.agentId);
      if (!SAFE_ID_PATTERN.test(agentId)) {
        res.status(400).json({ detail: 'Invalid agentId format.' });
        return;
      }
      try {
        const identity =
          AgentCryptographicIdentityService.getPublicIdentity(store, agentId);
        res.json(identity);
      } catch (err) {
        if (err instanceof AgentIdentityNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // 3. GET /api/v1/ai-security/agent-trust/agents/:agentId/keys
  router.get(
    '/agents/:agentId/keys',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res, next) => {
      const agentId = String(req.params.agentId);
      if (!SAFE_ID_PATTERN.test(agentId)) {
        res.status(400).json({ detail: 'Invalid agentId format.' });
        return;
      }
      try {
        AgentCryptographicIdentityService.ensureAgentIdentity(store, agentId);
        const keys = AgentCryptographicIdentityService.listAgentKeys(
          store,
          agentId
        );
        res.json({
          agent_id: agentId,
          storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
          storage_boundary_disclaimer: AGENT_KEY_STORAGE_DISCLAIMER,
          total: keys.length,
          keys,
        });
      } catch (err) {
        if (err instanceof AgentIdentityNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // 4. POST /api/v1/ai-security/agent-trust/agents/:agentId/keys/rotate
  router.post(
    '/agents/:agentId/keys/rotate',
    requirePermission('ai_security:agent_trust:keys'),
    requirePrivilegedMfa('KEY_ROTATION', { requireStepUpFreshness: true }),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res, next) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const agentId = String(req.params.agentId);
      if (!SAFE_ID_PATTERN.test(agentId)) {
        res.status(400).json({ detail: 'Invalid agentId format.' });
        return;
      }
      const payload = parseBody(AgentKeyRotateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const result = await AgentCryptographicIdentityService.rotateAgentKey(
          store,
          agentId,
          actorLabel,
          payload.reason,
          payload.ttl_days
        );
        res.status(201).json(result);
      } catch (err) {
        if (err instanceof AgentIdentityNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        if (err instanceof AgentKeyConflictError) {
          res.status(409).json({ detail: err.message });
          return;
        }
        next(err);
      }
    })
  );

  // 5. POST /api/v1/ai-security/agent-trust/agents/:agentId/keys/:keyId/revoke
  router.post(
    '/agents/:agentId/keys/:keyId/revoke',
    requirePermission('ai_security:agent_trust:keys'),
    requirePrivilegedMfa('KEY_ROTATION', { requireStepUpFreshness: true }),
    writeLimiter,
    (req: AuthenticatedRequest, res, next) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const agentId = String(req.params.agentId);
      const keyId = String(req.params.keyId);
      if (!SAFE_ID_PATTERN.test(agentId) || !/^[A-Za-z0-9_.:-]+$/.test(keyId)) {
        res.status(400).json({ detail: 'Invalid identifier format.' });
        return;
      }
      const payload = parseBody(AgentKeyRevokeSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const result = AgentCryptographicIdentityService.revokeAgentKey(
          store,
          agentId,
          keyId,
          payload.reason,
          actorLabel
        );
        res.json(result);
      } catch (err) {
        if (err instanceof AgentIdentityNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        if (err instanceof AgentKeyConflictError) {
          res.status(409).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // 6. POST /api/v1/ai-security/agent-trust/messages/verify
  router.post(
    '/messages/verify',
    requirePermission('ai_security:agent_trust:communicate'),
    writeLimiter,
    (req, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(AgentMessageVerifyRequestSchema, req, res);
      if (!payload) return;

      const result = SecureAgentMessageRouter.verifyEnvelopeOnly(
        store,
        payload.envelope,
        Boolean(payload.record_replay)
      );
      res.status(result.valid ? 200 : 403).json(result);
    }
  );

  // 7. POST /api/v1/ai-security/agent-trust/messages/send
  router.post(
    '/messages/send',
    requirePermission('ai_security:agent_trust:communicate'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(AgentMessageSendSchema, req, res);
      if (!payload) return;

      const { actorLabel, role } = getOperatorActor(req);
      try {
        const result = await SecureAgentMessageRouter.routeMessage(store, {
          ...payload,
          requested_by_actor: actorLabel,
          requested_by_role: role,
        });
        const statusCode =
          result.routing_record.decision === 'ALLOW' ? 200 : 403;
        res.status(statusCode).json(result);
      } catch (err) {
        res.status(400).json({
          detail: err instanceof Error ? err.message : 'Failed to route message.',
        });
      }
    })
  );

  // 8. GET /api/v1/ai-security/agent-trust/messages/history
  router.get(
    '/messages/history',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);
      const sender =
        typeof req.query.sender_agent_id === 'string'
          ? req.query.sender_agent_id
          : null;
      const receiver =
        typeof req.query.receiver_agent_id === 'string'
          ? req.query.receiver_agent_id
          : null;
      const status =
        typeof req.query.status === 'string'
          ? (req.query.status as AgentMessageRoutingStatus)
          : null;

      let items = [...store.agentMessageLog].reverse();
      if (sender) items = items.filter((m) => m.sender_agent_id === sender);
      if (receiver) items = items.filter((m) => m.receiver_agent_id === receiver);
      if (status) items = items.filter((m) => m.status === status);

      res.json({
        total: items.length,
        items: items.slice(0, limit),
      });
    }
  );

  // 9. POST /api/v1/ai-security/agent-trust/delegations
  router.post(
    '/delegations',
    requirePermission('ai_security:agent_trust:delegate'),
    requirePrivilegedMfa('DELEGATION_ADMIN', { requireStepUpFreshness: true }),
    writeLimiter,
    (req: AuthenticatedRequest, res, next) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(AgentDelegationCreateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const result = AgentDelegationTrustService.createDelegation(
          store,
          payload,
          actorLabel
        );
        res.status(201).json(result);
      } catch (err) {
        if (err instanceof AgentDelegationError) {
          const codeMap: Record<AgentDelegationError['code'], number> = {
            AGENT_NOT_FOUND: 404,
            DELEGATION_NOT_FOUND: 404,
            ALREADY_REVOKED: 409,
            SOURCE_IS_AI_INSTRUCTION: 403,
            AGENT_INACTIVE: 403,
            CREDENTIAL_INVALID: 403,
            SELF_DELEGATION_FORBIDDEN: 400,
            CIRCULAR_DELEGATION: 403,
            DEPTH_EXCEEDED: 403,
            PARENT_DELEGATION_INVALID: 403,
            SCOPE_ESCALATION_REJECTED: 403,
          };
          res.status(codeMap[err.code] ?? 400).json({
            error_code: err.code,
            detail: err.message,
          });
          return;
        }
        next(err);
      }
    }
  );

  // 10. GET /api/v1/ai-security/agent-trust/delegations
  router.get(
    '/delegations',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res) => {
      const agentId =
        typeof req.query.agent_id === 'string' ? req.query.agent_id : null;
      const activeOnly = req.query.active_only === 'true';
      const items = AgentDelegationTrustService.listDelegations(store, {
        agent_id: agentId,
        active_only: activeOnly,
      });
      res.json({
        total: items.length,
        items,
      });
    }
  );

  // 11. POST /api/v1/ai-security/agent-trust/delegations/:delegationId/revoke
  router.post(
    '/delegations/:delegationId/revoke',
    requirePermission('ai_security:agent_trust:delegate'),
    requirePrivilegedMfa('DELEGATION_ADMIN', { requireStepUpFreshness: true }),
    writeLimiter,
    (req: AuthenticatedRequest, res, next) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const delegationId = String(req.params.delegationId);
      if (!/^[A-Za-z0-9_.:-]+$/.test(delegationId)) {
        res.status(400).json({ detail: 'Invalid delegationId format.' });
        return;
      }
      const payload = parseBody(AgentDelegationRevokeSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const result = AgentDelegationTrustService.revokeDelegation(
          store,
          delegationId,
          payload.reason,
          actorLabel
        );
        res.json(result);
      } catch (err) {
        if (err instanceof AgentDelegationError) {
          res.status(err.code === 'DELEGATION_NOT_FOUND' ? 404 : 409).json({
            error_code: err.code,
            detail: err.message,
          });
          return;
        }
        next(err);
      }
    }
  );

  // 12. GET /api/v1/ai-security/agent-trust/trust/assessments
  router.get(
    '/trust/assessments',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);
      const sender =
        typeof req.query.sender_agent_id === 'string'
          ? req.query.sender_agent_id
          : null;
      const receiver =
        typeof req.query.receiver_agent_id === 'string'
          ? req.query.receiver_agent_id
          : null;
      const decision =
        typeof req.query.decision === 'string'
          ? (req.query.decision as AgentTrustDecision)
          : null;

      let items = [...store.agentTrustAssessments].reverse();
      if (sender) items = items.filter((a) => a.sender_agent_id === sender);
      if (receiver) items = items.filter((a) => a.receiver_agent_id === receiver);
      if (decision) items = items.filter((a) => a.decision === decision);

      res.json({
        total: items.length,
        items: items.slice(0, limit),
      });
    }
  );

  // 13. GET /api/v1/ai-security/agent-trust/metrics
  router.get(
    '/metrics',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (_req, res) => {
      res.json(SecureAgentMessageRouter.getMetrics(store));
    }
  );

  // 14. GET /api/v1/ai-security/agent-trust/simulations/catalog
  router.get(
    '/simulations/catalog',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (_req, res) => {
      res.json({
        total: AGENT_TRUST_SIMULATION_CATALOG.length,
        scenarios: AGENT_TRUST_SIMULATION_CATALOG,
      });
    }
  );

  // 15. POST /api/v1/ai-security/agent-trust/simulations
  router.post(
    '/simulations',
    requirePermission('ai_security:agent_trust:communicate'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(AgentTrustSimulateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const run = await SecureAgentMessageRouter.runSimulationScenario(
          store,
          payload.scenario_id,
          actorLabel
        );
        res.status(201).json(run);
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error ? err.message : 'Failed to run simulation.',
        });
      }
    })
  );

  // 16. GET /api/v1/ai-security/agent-trust/simulations/runs
  router.get(
    '/simulations/runs',
    requirePermission('ai_security:agent_trust:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 100);
      const items = [...store.agentTrustSimulationRuns].reverse();
      res.json({
        total: items.length,
        items: items.slice(0, limit),
      });
    }
  );

  return router;
}
