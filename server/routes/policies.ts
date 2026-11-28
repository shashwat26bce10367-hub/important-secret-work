import crypto from 'node:crypto';
import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { AuditService } from '../services/auditService.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import type { TrustFabricStore } from '../store.ts';
import type { PolicyRecord } from '../types.ts';
import {
  PolicyCreateSchema,
  PolicyUpdateSchema,
  parseBody,
} from '../validation.ts';

export function createPoliciesRouter(store: TrustFabricStore): Router {
  const router = Router();

  router.get(
    '/',
    requirePermission('policies:read'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const version = safeCache.getVersion('policies');
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const cacheKey = `policies:all:${roleScope}:v${version}`;
      const cached = safeCache.get<PolicyRecord[]>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const sorted = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () => [...store.policies].sort((a, b) => a.priority - b.priority)
      );
      safeCache.setIfVersionMatches(cacheKey, sorted, 'policies', version, 10_000, [
        'policies',
      ]);
      res.json(sorted);
    })
  );

  router.post(
    '/',
    requirePermission('policies:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(PolicyCreateSchema, req, res);
      if (!payload) return;

      const pid =
        payload.id ||
        `POL-${crypto.randomBytes(3).toString('hex').slice(0, 5).toUpperCase()}`;
      if (store.policies.some((p) => p.id === pid)) {
        res.status(409).json({ detail: 'Policy ID already exists.' });
        return;
      }

      const now = new Date().toISOString();
      const policy: PolicyRecord = {
        id: pid,
        name: payload.name,
        description: payload.description,
        enabled: payload.enabled,
        priority: payload.priority,
        subject_role: payload.subject_role,
        action_scope: payload.action_scope,
        resource_classification: payload.resource_classification,
        resource_code: payload.resource_code,
        require_approved_destination: payload.require_approved_destination,
        condition_expression: payload.condition_expression,
        effect: payload.effect,
        hit_count_24h: 0,
        created_at: now,
        updated_at: now,
      };
      store.policies.push(policy);
      safeCache.invalidatePolicies();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Policy Created',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: policy.resource_code,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: policy.id,
        summary: `Created policy ${policy.id} (${policy.name}) effect=${policy.effect}.`,
        payload: {
          effect: policy.effect,
          classification: policy.resource_classification,
        },
      });

      res.status(201).json(policy);
    }
  );

  router.patch(
    '/:policyId',
    requirePermission('policies:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(PolicyUpdateSchema, req, res);
      if (!payload) return;

      const policy = store.policies.find((p) => p.id === req.params.policyId);
      if (!policy) {
        res.status(404).json({ detail: 'Policy not found.' });
        return;
      }

      if (payload.enabled !== undefined) policy.enabled = payload.enabled;
      if (payload.priority !== undefined) policy.priority = payload.priority;
      if (payload.effect !== undefined) policy.effect = payload.effect;
      if (payload.description !== undefined) {
        policy.description = payload.description;
      }
      policy.updated_at = new Date().toISOString();
      safeCache.invalidatePolicies();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Policy Updated',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: policy.resource_code,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: policy.id,
        summary: `Updated policy ${policy.id} enabled=${policy.enabled} effect=${policy.effect}.`,
        payload: { enabled: policy.enabled },
      });

      res.json(policy);
    }
  );

  router.delete(
    '/:policyId',
    requirePermission('policies:write'),
    (req: AuthenticatedRequest, res) => {
      const idx = store.policies.findIndex((p) => p.id === req.params.policyId);
      if (idx === -1) {
        res.status(404).json({ detail: 'Policy not found.' });
        return;
      }
      const [removed] = store.policies.splice(idx, 1);
      safeCache.invalidatePolicies();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Policy Deleted',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: removed.resource_code,
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: removed.id,
        summary: `Deleted policy ${removed.id} (${removed.name}).`,
        payload: { policy_id: removed.id },
      });

      res.json({ success: true, deleted_policy: removed });
    }
  );

  return router;
}
