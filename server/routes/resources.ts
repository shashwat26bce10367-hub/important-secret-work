import crypto from 'node:crypto';
import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  isRequestAdmin,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { AuditService } from '../services/auditService.ts';
import { DataShadowService } from '../services/dataShadowService.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import type { TrustFabricStore } from '../store.ts';
import type { ResourceRecord } from '../types.ts';
import {
  ResourceCreateSchema,
  ResourceUpdateSchema,
  parseBody,
} from '../validation.ts';

export function createResourcesRouter(store: TrustFabricStore): Router {
  const router = Router();
  const publicReadLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'resources-read',
    envMaxVar: 'TRUSTFABRIC_PUBLIC_READ_RATE_LIMIT',
  });

  router.get(
    '/',
    publicReadLimiter,
    asyncHandler(async (req, res) => {
      const isAdmin = await isRequestAdmin(req);
      const version = safeCache.getVersion('resources');
      const scopeKey = isAdmin ? 'admin' : 'public';
      const cacheKey = `resources:list:${scopeKey}:v${version}`;
      const cached = safeCache.get<unknown[]>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const filtered = await requestDeduplicator.executeScoped(
        scopeKey,
        cacheKey,
        async () => {
          const list = DataShadowService.listResources(store);
          return isAdmin ? list : list.filter((r) => !r.is_decoy);
        }
      );
      safeCache.setIfVersionMatches(cacheKey, filtered, 'resources', version, 5000, [
        'resources',
      ]);
      res.json(filtered);
    })
  );

  router.post(
    '/',
    requirePermission('resources:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ResourceCreateSchema, req, res);
      if (!payload) return;

      const codeNorm = payload.code.trim().toUpperCase();
      if (store.resources.some((r) => r.code === codeNorm)) {
        res.status(409).json({ detail: `Resource '${codeNorm}' already exists.` });
        return;
      }

      const now = new Date().toISOString();
      const resource: ResourceRecord = {
        id: `res-${crypto.randomBytes(4).toString('hex')}`,
        code: codeNorm,
        name: payload.name.trim(),
        kind: payload.kind,
        classification: payload.classification,
        owner_team: payload.owner_team,
        encryption: payload.encryption,
        records_count: payload.records_count,
        restrictions: payload.restrictions,
        is_decoy: payload.is_decoy,
        is_active: true,
        created_at: now,
        updated_at: now,
      };
      store.resources.push(resource);
      safeCache.invalidateResources();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Resource Registered',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: resource.code,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DATASHADOW-REG',
        summary: `Created protected resource ${resource.code} (${resource.classification}).`,
        payload: { classification: resource.classification },
      });

      res.status(201).json(resource);
    }
  );

  router.get(
    '/:resourceId',
    publicReadLimiter,
    asyncHandler(async (req, res) => {
      const resource = DataShadowService.getResourceByCodeOrId(
        store,
        String(req.params.resourceId)
      );
      if (!resource) {
        res.status(404).json({ detail: 'Resource not found.' });
        return;
      }
      if (resource.is_decoy && !(await isRequestAdmin(req))) {
        res.status(404).json({ detail: 'Resource not found.' });
        return;
      }
      res.json(resource);
    })
  );

  router.patch(
    '/:resourceId',
    requirePermission('resources:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ResourceUpdateSchema, req, res);
      if (!payload) return;

      const targetIdentifier = String(req.params.resourceId);
      const decoy = DataShadowService.findDecoyByCodeOrId(
        store,
        targetIdentifier
      );
      const resource = DataShadowService.getMutableResourceByCodeOrId(
        store,
        targetIdentifier
      );
      if (decoy || !resource) {
        if (decoy) {
          const admin = req.operator?.actorLabel || 'administrator';
          AuditService.recordAuditEvent(store, {
            request_id: null,
            event_type: 'Resource Decoy Mutation Blocked',
            agent_id: 'ADMINISTRATOR',
            agent_name: admin,
            resource_name: decoy.code,
            decision: 'DENY',
            severity: 'WARNING',
            policy_id: 'DATASHADOW-DECOY-IMMUTABLE',
            summary: `Blocked attempt to mutate deception asset ${decoy.code} (${decoy.id}) via PATCH /resources.`,
            payload: { decoy_id: decoy.id },
          });
          res.status(409).json({
            detail: `PHANTOMNET deception asset '${decoy.code}' cannot be modified via DataShadow resource endpoints; manage decoys through /api/v1/phantomnet/decoys.`,
            code: 'DECOY_IMMUTABLE_ASSET',
          });
          return;
        }
        res.status(404).json({ detail: 'Resource not found.' });
        return;
      }

      if (payload.name !== undefined) resource.name = payload.name;
      if (payload.classification !== undefined) {
        resource.classification = payload.classification;
      }
      if (payload.owner_team !== undefined) {
        resource.owner_team = payload.owner_team;
      }
      if (payload.restrictions !== undefined) {
        resource.restrictions = payload.restrictions;
      }
      if (payload.is_active !== undefined) {
        resource.is_active = payload.is_active;
      }
      resource.updated_at = new Date().toISOString();
      safeCache.invalidateResources();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Resource Classification Updated',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: resource.code,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DATASHADOW-CLASS',
        summary: `Updated resource ${resource.code} classification=${resource.classification}.`,
        payload: {
          classification: resource.classification,
          active: resource.is_active,
        },
      });

      res.json(resource);
    }
  );

  return router;
}
