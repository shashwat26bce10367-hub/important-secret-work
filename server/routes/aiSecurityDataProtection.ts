import { Router } from 'express';
import {
  authenticateOperator,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { hasPermission, type EnterpriseRole } from '../security/rbac.ts';
import { AiDataLeakagePreventionEngine } from '../services/aiSecurity/aiDataLeakagePreventionEngine.ts';
import {
  AI_MEMORY_PERSISTENCE_DISCLAIMER,
  AI_MEMORY_PERSISTENCE_SCOPE,
  AiMemorySecurityEngine,
} from '../services/aiSecurity/aiMemorySecurityEngine.ts';
import { DataProtectionService } from '../services/aiSecurity/dataProtectionService.ts';
import {
  RAG_VECTOR_STORE_DISCLAIMER,
  RAG_VECTOR_STORE_MODE,
  SecureRagEngine,
} from '../services/aiSecurity/secureRagEngine.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  DataProtectionClassification,
  DlpDecision,
  DlpInspectionTarget,
  MemoryRecordStatus,
} from '../types.ts';
import {
  DataProtectionPolicyUpdateSchema,
  DataProtectionSimulateSchema,
  DlpInspectSchema,
  MemoryCreateSchema,
  MemoryRevokeSchema,
  MemoryRollbackSchema,
  MemoryUpdateSchema,
  RagInspectSchema,
  RagRetrieveSchema,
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
  role: EnterpriseRole;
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

export function createAiSecurityDataProtectionRouter(
  store: TrustFabricStore
): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 240,
    keyPrefix: 'ai-data-protection-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'ai-data-protection-write',
  });

  // ---------------------------------------------------------------------------
  // 1. GET /api/v1/ai-security/data-protection/status
  // Sanitized status summary accessible to any authenticated operator (including VIEWER)
  // ---------------------------------------------------------------------------
  router.get(
    '/data-protection/status',
    authenticateOperator,
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const { role } = getOperatorActor(req);
      const metrics = DataProtectionService.getMetrics(store);
      const canReadDetailed = hasPermission(
        role,
        'ai_security:data_protection:read'
      );

      res.json({
        stage: '7D',
        module: 'AI_MEMORY_SECURITY_RAG_POISONING_AND_DLP',
        operational:
          store.memoryCheckAvailable &&
          store.ragCheckAvailable &&
          store.dlpCheckAvailable,
        policy_version: store.dataProtectionPolicyConfig.policy_version,
        fail_closed_enabled:
          store.dataProtectionPolicyConfig.fail_closed_on_mandatory_check_error,
        persistence_scope: AI_MEMORY_PERSISTENCE_SCOPE,
        persistence_disclaimer: AI_MEMORY_PERSISTENCE_DISCLAIMER,
        vector_store_mode: RAG_VECTOR_STORE_MODE,
        vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
        raw_secrets_stored: false,
        retrieved_content_authority: 'ANALYZE_AS_DATA_ONLY',
        totals_summary: {
          total_memories: metrics.totals.total_memories,
          active_memories: metrics.totals.active_memories,
          quarantined_or_tampered_memories:
            metrics.totals.quarantined_memories +
            metrics.totals.tamper_detected_memories,
          total_rag_documents: metrics.totals.total_rag_documents,
          blocked_rag_retrievals: metrics.totals.blocked_rag_retrievals,
          total_dlp_events: metrics.totals.total_dlp_events,
          dlp_blocked_or_quarantined: metrics.totals.dlp_blocked_or_quarantined,
          external_egress_blocked: metrics.totals.external_egress_blocked,
        },
        ...(canReadDetailed
          ? {
              dlp_decision_breakdown: metrics.dlp_decision_breakdown,
              dlp_category_counts: metrics.dlp_category_counts,
            }
          : {}),
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 2. GET /api/v1/ai-security/data-protection/metrics
  // ---------------------------------------------------------------------------
  router.get(
    '/data-protection/metrics',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (_req, res) => {
      res.json(DataProtectionService.getMetrics(store));
    }
  );

  // ---------------------------------------------------------------------------
  // 3. GET /api/v1/ai-security/data-protection/policy
  // ---------------------------------------------------------------------------
  router.get(
    '/data-protection/policy',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (_req, res) => {
      res.json(DataProtectionService.getPolicyConfig(store));
    }
  );

  // ---------------------------------------------------------------------------
  // 4. PATCH /api/v1/ai-security/data-protection/policy
  // ---------------------------------------------------------------------------
  router.patch(
    '/data-protection/policy',
    requirePermission('ai_security:data_protection:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(DataProtectionPolicyUpdateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const updated = DataProtectionService.updatePolicyConfig(
        store,
        payload,
        actorLabel
      );
      res.json(updated);
    }
  );

  // ---------------------------------------------------------------------------
  // 5. GET /api/v1/ai-security/data-protection/simulations
  // ---------------------------------------------------------------------------
  router.get(
    '/data-protection/simulations',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 25, 1, 100);
      res.json({
        scenarios: DataProtectionService.getSimulationCatalog(),
        runs: store.dataProtectionSimulationRuns.slice(0, limit),
        total_runs: store.dataProtectionSimulationRuns.length,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 6. POST /api/v1/ai-security/data-protection/simulate
  // ---------------------------------------------------------------------------
  router.post(
    '/data-protection/simulate',
    requirePermission('ai_security:data_protection:simulate'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(DataProtectionSimulateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const run = DataProtectionService.runSimulationScenario(
        store,
        payload.scenario_id,
        actorLabel
      );
      res.status(201).json(run);
    }
  );

  // ---------------------------------------------------------------------------
  // 7. GET /api/v1/ai-security/memory
  // ---------------------------------------------------------------------------
  router.get(
    '/memory',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (req, res) => {
      const ownerAgentId =
        typeof req.query.owner_agent_id === 'string' &&
        req.query.owner_agent_id.trim()
          ? req.query.owner_agent_id.trim()
          : null;
      const status =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? (req.query.status.trim().toUpperCase() as MemoryRecordStatus)
          : null;
      const classification =
        typeof req.query.classification === 'string' &&
        req.query.classification.trim()
          ? (req.query.classification
              .trim()
              .toUpperCase() as DataProtectionClassification)
          : null;
      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);

      const memories = AiMemorySecurityEngine.listMemories(store, {
        owner_agent_id: ownerAgentId,
        status,
        classification,
        limit,
      });

      res.json({
        persistence_scope: AI_MEMORY_PERSISTENCE_SCOPE,
        persistence_disclaimer: AI_MEMORY_PERSISTENCE_DISCLAIMER,
        total: memories.length,
        memories,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 8. POST /api/v1/ai-security/memory
  // ---------------------------------------------------------------------------
  router.post(
    '/memory',
    requirePermission('ai_security:data_protection:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(MemoryCreateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.createMemory(store, {
        ...payload,
        actor: actorLabel,
      });

      res.status(result.allowed ? 201 : 403).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 9. GET /api/v1/ai-security/memory/:memoryId
  // ---------------------------------------------------------------------------
  router.get(
    '/memory/:memoryId',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const memoryId = String(req.params.memoryId || '').trim();
      if (!memoryId || !SAFE_ID_PATTERN.test(memoryId)) {
        res.status(422).json({ detail: 'Invalid memoryId parameter.' });
        return;
      }

      const requesterAgentId =
        typeof req.query.requester_agent_id === 'string' &&
        req.query.requester_agent_id.trim()
          ? req.query.requester_agent_id.trim()
          : null;
      const delegationId =
        typeof req.query.delegation_id === 'string' &&
        req.query.delegation_id.trim()
          ? req.query.delegation_id.trim()
          : null;

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.readMemory(store, {
        memory_id: memoryId,
        requester_agent_id: requesterAgentId,
        delegation_id: delegationId,
        actor: actorLabel,
      });

      if (result.violation_code === 'MEMORY_NOT_FOUND') {
        res.status(404).json(result);
        return;
      }
      res.status(result.allowed ? 200 : 403).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 10. PATCH /api/v1/ai-security/memory/:memoryId
  // ---------------------------------------------------------------------------
  router.patch(
    '/memory/:memoryId',
    requirePermission('ai_security:data_protection:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const memoryId = String(req.params.memoryId || '').trim();
      if (!memoryId || !SAFE_ID_PATTERN.test(memoryId)) {
        res.status(422).json({ detail: 'Invalid memoryId parameter.' });
        return;
      }
      const payload = parseBody(MemoryUpdateSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.updateMemory(store, {
        memory_id: memoryId,
        requester_agent_id: payload.requester_agent_id,
        content: payload.content,
        change_reason: payload.change_reason,
        expected_version: payload.expected_version,
        write_nonce: payload.write_nonce,
        actor: actorLabel,
      });

      if (result.violation_code === 'MEMORY_NOT_FOUND') {
        res.status(404).json(result);
        return;
      }
      res.status(result.allowed ? 200 : 403).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 11. POST /api/v1/ai-security/memory/:memoryId/verify
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/:memoryId/verify',
    requirePermission('ai_security:data_protection:verify'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const memoryId = String(req.params.memoryId || '').trim();
      if (!memoryId || !SAFE_ID_PATTERN.test(memoryId)) {
        res.status(422).json({ detail: 'Invalid memoryId parameter.' });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.verifyMemoryIntegrity(
        store,
        memoryId,
        actorLabel
      );

      if (result.violation_code === 'MEMORY_NOT_FOUND') {
        res.status(404).json(result);
        return;
      }
      res.status(result.integrity_valid ? 200 : 409).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 12. POST /api/v1/ai-security/memory/:memoryId/revoke
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/:memoryId/revoke',
    requirePermission('ai_security:data_protection:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const memoryId = String(req.params.memoryId || '').trim();
      if (!memoryId || !SAFE_ID_PATTERN.test(memoryId)) {
        res.status(422).json({ detail: 'Invalid memoryId parameter.' });
        return;
      }
      const payload = parseBody(MemoryRevokeSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.revokeMemory(store, {
        memory_id: memoryId,
        reason: payload.reason,
        actor: actorLabel,
      });

      if (result.violation_code === 'MEMORY_NOT_FOUND') {
        res.status(404).json(result);
        return;
      }
      res.status(result.allowed ? 200 : 409).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 13. POST /api/v1/ai-security/memory/:memoryId/rollback
  // ---------------------------------------------------------------------------
  router.post(
    '/memory/:memoryId/rollback',
    requirePermission('ai_security:data_protection:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const memoryId = String(req.params.memoryId || '').trim();
      if (!memoryId || !SAFE_ID_PATTERN.test(memoryId)) {
        res.status(422).json({ detail: 'Invalid memoryId parameter.' });
        return;
      }
      const payload = parseBody(MemoryRollbackSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const result = AiMemorySecurityEngine.rollbackMemory(store, {
        memory_id: memoryId,
        target_version: payload.target_version,
        reason: payload.reason,
        actor: actorLabel,
      });

      if (result.violation_code === 'MEMORY_NOT_FOUND') {
        res.status(404).json(result);
        return;
      }
      res.status(result.allowed ? 200 : 400).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 14. GET /api/v1/ai-security/rag/sources
  // ---------------------------------------------------------------------------
  router.get(
    '/rag/sources',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (_req, res) => {
      const sources = SecureRagEngine.listSources(store);
      res.json({
        stage: '7D',
        ...sources,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 15. POST /api/v1/ai-security/rag/retrieve
  // ---------------------------------------------------------------------------
  router.post(
    '/rag/retrieve',
    requirePermission('ai_security:data_protection:inspect'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(RagRetrieveSchema, req, res);
      if (!payload) return;

      const { actorLabel, role } = getOperatorActor(req);
      const result = SecureRagEngine.retrieveAndInspect(store, {
        agent_id: payload.agent_id,
        query: payload.query,
        top_k: payload.top_k,
        doc_filter_ids: payload.doc_filter_ids,
        delegation_id: payload.delegation_id,
        actor: actorLabel,
        actor_role: role,
        is_synthetic_demo: payload.is_synthetic_demo,
      });

      res.status(result.allowed ? 200 : 403).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 16. POST /api/v1/ai-security/rag/inspect
  // ---------------------------------------------------------------------------
  router.post(
    '/rag/inspect',
    requirePermission('ai_security:data_protection:inspect'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(RagInspectSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const targetType =
        payload.target_type ??
        (payload.doc_id
          ? 'DOCUMENT'
          : payload.embedding_id
          ? 'EMBEDDING'
          : 'RAW_PAYLOAD');
      const result = SecureRagEngine.inspectDocumentOrEmbedding(store, {
        target_type: targetType,
        doc_id: payload.doc_id,
        embedding_id: payload.embedding_id,
        agent_id: payload.agent_id,
        content: payload.content ?? payload.raw_content,
        metadata: payload.metadata,
        classification: payload.classification,
        actor: actorLabel,
      });

      res.status(result.safe ? 200 : 403).json(result);
    }
  );

  // ---------------------------------------------------------------------------
  // 17. POST /api/v1/ai-security/dlp/inspect
  // ---------------------------------------------------------------------------
  router.post(
    '/dlp/inspect',
    requirePermission('ai_security:data_protection:inspect'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Prototype-pollution key '${protoKey}' is strictly forbidden.`,
        });
        return;
      }
      const payload = parseBody(DlpInspectSchema, req, res);
      if (!payload) return;

      const { actorLabel } = getOperatorActor(req);
      const event = AiDataLeakagePreventionEngine.inspectContent(store, {
        target_type: payload.target_type,
        content: payload.content,
        classification: payload.classification,
        agent_id: payload.agent_id,
        destination_id: payload.destination_id,
        destination_url: payload.destination_url,
        actor: actorLabel,
        is_synthetic_demo: payload.is_synthetic_demo,
      });

      res.status(event.allowed ? 200 : 403).json(event);
    }
  );

  // ---------------------------------------------------------------------------
  // 18. GET /api/v1/ai-security/dlp/events
  // ---------------------------------------------------------------------------
  router.get(
    '/dlp/events',
    requirePermission('ai_security:data_protection:read'),
    readLimiter,
    (req, res) => {
      const targetType =
        typeof req.query.target_type === 'string' && req.query.target_type.trim()
          ? (req.query.target_type.trim().toUpperCase() as DlpInspectionTarget)
          : null;
      const decision =
        typeof req.query.decision === 'string' && req.query.decision.trim()
          ? (req.query.decision.trim().toUpperCase() as DlpDecision)
          : null;
      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);

      let events = [...store.dlpEvents];
      if (targetType) {
        events = events.filter((e) => e.target_type === targetType);
      }
      if (decision) {
        events = events.filter((e) => e.decision === decision);
      }

      res.json({
        total: events.length,
        total_in_store: store.dlpEvents.length,
        raw_secrets_stored: false,
        events: events.slice(0, limit),
      });
    }
  );

  return router;
}
